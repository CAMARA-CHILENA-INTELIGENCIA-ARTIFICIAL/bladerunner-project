# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-engine``: container ``engine`` of the ``bladerunner-controller`` pod, without a
token (ADR-014 as amended on 2026-12-10).

It starts the signer from the immutable ConfigMap file before anything else, so a missing or
malformed file stops it; then loads the policy and reads ``K_act`` and ``K_grant``. It holds the
sessions (``engine.sessions``), each with a policy engine built here: the approval verifier over
the policy's signers and a nonce store under the evidence folder (the same verifier checks a
session's signed extension), one ``RemoteActuator`` per
action of the policy, ``K_act`` for the orders, the process's ``CancelSender`` and the remote
resolver, which asks the controller on ``resolver_socket`` and accepts only a server whose uid
is ``controller_uid`` (the engine mounts that folder read-only). It answers the operator's
commands the controller relays (``engine.operator``). Turned on (``BLADERUNNER_CCHIA``), it
has the CCHIA Security Compiler run in every session, in CCHIA's own container and never here
(``cchia_assessor``, ADR-017 item 8); off, every session records ``cchia_off``, and ``status``
says ``cchia: "off"``.
A containment is checked by two sources that are not the actuator (``policy.checker``, ADR-016 item
7): the granter's own reading, asked with ``K_grant``, and the pod sensor's heartbeats as the
session stored them. Without either, it is unverified, never held. It is looked at again while the
session lives (``EngineSessions.recheck``). Before it answers anything it asks for the revoke of
the sessions an earlier engine left unsealed on disk (``EngineSessions.revoke_orphans``, D26). It serves the engine socket, answered only to ``controller_uid``.
"""

from __future__ import annotations

import logging
import os
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.cchia.ingest import assessment_schema
from bladerunner.cchia.remote import ContainerAssessor, TokenSource
from bladerunner.config import SignerConfig, start_signer
from bladerunner.controller.files import load_order_key
from bladerunner.controller.processes import ENGINE_SOCKET_MODE, SocketService, _main
from bladerunner.controller.server import checked_unix_client
from bladerunner.controller.settings import (
    CchiaSettings,
    ConfigError,
    EngineSettings,
    cchia_switch,
)
from bladerunner.controller.wire import Handler
from bladerunner.engine.operator import Operations, operator_handlers
from bladerunner.engine.resolver import RemoteTargetResolver
from bladerunner.engine.sessions import EngineFactory, EngineParts, EngineSessions, engine_handlers
from bladerunner.hunt.promotion import PromotionVerifier
from bladerunner.hunt.proposals import TargetResolver
from bladerunner.hunt.release import ReleaseVerifier
from bladerunner.hunt.session import Assessor, ExtensionVerifier, HuntSession
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.checker import GranterChecker
from bladerunner.policy.engine import CancelSender, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.remote import RemoteActuator, RemoteReleaser

logger = logging.getLogger(__name__)

KeyLoader = Callable[[Path], OrderKey]


CONNECT_TIMEOUT_S = 2.0


def cchia_assessor(section: CchiaSettings | None, token: TokenSource) -> Assessor | None:
    """The sessions' CCHIA assessor from the config's ``cchia`` section, which runs CCHIA in its own
    container with the ``token`` of each run; None without one. An unusable schema raises
    ``ValueError``: the engine does not start (fail closed)."""
    if section is None:
        return None
    path, uid = Path(section.socket), section.container_uid
    return ContainerAssessor(
        connect=lambda: checked_unix_client(path, uid, CONNECT_TIMEOUT_S),
        token=token,
        output_dir=Path(section.output_dir),
        schema=assessment_schema(Path(section.entry).parent.parent),
        deadlines={"before": section.before_deadline_s, "after": section.after_deadline_s},
    )


def controller_connector(path: Path, controller_uid: int) -> Callable[[], socket.socket]:
    """Connections to the controller's resolver socket, refused unless its server runs as
    ``controller_uid`` (``SO_PEERCRED``)."""

    return lambda: checked_unix_client(path, controller_uid, CONNECT_TIMEOUT_S)


def session_verifier(
    policy: Policy, nonces: NonceStore, resolver: TargetResolver
) -> ApprovalVerifier:
    """The approval verifier of a session: the policy's signers and roles, its validity and
    two-person rungs, and the process's nonce store."""
    return ApprovalVerifier(
        policy.signers_path,
        policy.signers,
        policy.signer_roles,
        nonces,
        resolver,
        max_validity=policy.approval_validity,
        two_person_rungs=policy.two_person_rungs,
    )


def production_engines(
    policy: Policy, k_act: OrderKey, actuator_url: str, nonces: NonceStore
) -> EngineFactory:
    """The policy engine of each session of the deployment."""

    def make(parts: EngineParts) -> PolicyEngine:
        verifier = session_verifier(policy, nonces, parts.resolver)
        actuators = [
            RemoteActuator(action, rung, actuator_url)
            for rung, actions in policy.rung_actions.items()
            for action in actions
        ]
        return PolicyEngine(
            parts.policy,
            actuators,
            verifier,
            GranterChecker(parts.grant_sender, parts.clock),
            parts.clock,
            order_key=k_act,
            cancel_sender=parts.cancel_sender,
            grant_sender=parts.grant_sender,
            releaser=RemoteReleaser(actuator_url),
        )

    return make


def production_extensions(
    policy: Policy, nonces: NonceStore, resolver: TargetResolver
) -> Callable[[HuntSession], ExtensionVerifier]:
    """What checks a session's signed extension: the same verifier, signers and nonces as its
    approvals (``ApprovalVerifier.extension_verifier``)."""

    def make(session: HuntSession) -> ExtensionVerifier:
        return session_verifier(policy, nonces, resolver).extension_verifier(session)

    return make


def production_promotions(
    policy: Policy, nonces: NonceStore, resolver: TargetResolver
) -> Callable[[HuntSession], PromotionVerifier]:
    """What checks a session's signed promotion to ``enforce`` (ADR-015): the same verifier,
    signers and nonces as its approvals (``ApprovalVerifier.promotion_verifier``)."""

    def make(session: HuntSession) -> PromotionVerifier:
        return session_verifier(policy, nonces, resolver).promotion_verifier(session)

    return make


def production_releases(
    policy: Policy, nonces: NonceStore, resolver: TargetResolver
) -> Callable[[HuntSession], ReleaseVerifier]:
    """What checks a session's signed release of its containment (ADR-016 item 9): the same
    verifier, signers and nonces as its approvals (``ApprovalVerifier.release_verifier``)."""

    def make(session: HuntSession) -> ReleaseVerifier:
        return session_verifier(policy, nonces, resolver).release_verifier(session)

    return make


@dataclass
class EngineRuntime:
    settings: EngineSettings
    signer: SignerConfig
    policy: Policy
    k_act: OrderKey
    k_grant: OrderKey
    cancel_sender: CancelSender
    grant_sender: GrantSender
    sessions: EngineSessions
    handlers: dict[str, Handler]
    _socket: SocketService | None = field(default=None, init=False)

    def start(self) -> None:
        self.sessions.revoke_orphans()  # first: an open could not tell its session from theirs
        self._socket = SocketService(
            self.settings.engine_socket,
            ENGINE_SOCKET_MODE,
            self.handlers,
            frozenset({self.settings.controller_uid}),
        )
        self._socket.start()
        self.cancel_sender.start()
        self.grant_sender.start()
        self.sessions.start()

    def stop(self) -> None:
        if self._socket is not None:
            self._socket.stop()
        self.sessions.close()
        self.cancel_sender.close()
        self.grant_sender.close()


def build_engine(
    settings: EngineSettings,
    *,
    load_key: KeyLoader | None = None,
    connect_controller: Callable[[], socket.socket] | None = None,
    env: Mapping[str, str] | None = None,
) -> EngineRuntime:
    """The engine process: its signer first, then the policy, the keys and the sessions. Its
    sessions run CCHIA only if ``env`` says so (``settings.cchia_switch``). ``env`` also names the
    cluster's API server, which the detector profile must declare (``DetectorProfile.in_cluster``)."""
    cchia = cchia_switch(env or {})
    if cchia and settings.cchia is None:
        raise ConfigError("CCHIA is turned on without the cchia section that names its container")
    load_key = load_key or load_order_key
    signer = start_signer(Path(settings.signer_config))  # before any verifier: fail closed
    policy = load_policy(Path(settings.policy_dir))
    policy = replace(policy, detectors=policy.detectors.in_cluster(env or {}))
    detectors = policy.detectors
    unsaid = [
        *(
            ["apiserver_endpoints does not name this cluster's API server"]
            if detectors.of_another_cluster or not detectors.apiserver_endpoints
            else []
        ),
        *(
            ["apiserver_direct_endpoints is absent: declare its addresses, or [] if there are none"]
            if detectors.apiserver_direct_endpoints is None
            else []
        ),
    ]
    if unsaid:
        logger.warning(
            "detectors.json: %s; what a workload that does not use the API server connects to is no"
            " evidence (docs/deployment.md)",
            "; ".join(unsaid),
        )
    k_act = load_key(Path(settings.k_act_file))
    k_grant = load_key(Path(settings.k_grant_file))
    sender = CancelSender(k_act, settings.actuator_url)
    grants = GrantSender(k_grant, settings.granter_url)
    connect = connect_controller or controller_connector(
        Path(settings.resolver_socket), settings.controller_uid
    )
    evidence = Path(settings.evidence_dir)
    nonces = NonceStore(evidence)  # one store for the approvals and extensions of every session
    resolver = RemoteTargetResolver(connect)
    sessions = EngineSessions(
        policy=policy,
        evidence_root=evidence,
        cluster=settings.cluster,
        resolver=resolver,
        cancel_sender=sender,
        grant_sender=grants,
        engine_factory=production_engines(policy, k_act, settings.actuator_url, nonces),
        extension_verifiers=production_extensions(policy, nonces, resolver),
        promotion_verifiers=production_promotions(policy, nonces, resolver),
        release_verifiers=production_releases(policy, nonces, resolver),
        signer_config=str(signer.config_path),
        assessor=cchia_assessor(settings.cchia if cchia else None, grants.ask_cchia_token),
        cchia_off=not cchia,
    )

    def ping(args: object) -> object:
        return {"process": "engine", "policy_version": policy.version}

    handlers: dict[str, Handler] = {
        **engine_handlers(sessions),
        **operator_handlers(Operations(sessions)),
        "ping": ping,
    }
    return EngineRuntime(
        settings, signer, policy, k_act, k_grant, sender, grants, sessions, handlers
    )


def main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-engine",
        EngineSettings.load,
        lambda settings: build_engine(settings, env=os.environ),
    )
