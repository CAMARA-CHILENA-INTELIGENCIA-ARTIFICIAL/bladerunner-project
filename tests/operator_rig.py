# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's sessions with the operator's commands (C18): real evidence, a real verifier over
the test principals, spy actuators, a granter that grants everything, and the proposer played by
the test (no proposer exists in production before TASK-026).

Every session opens in ``observe`` (ADR-015); ``start("enforce")`` promotes it through the socket,
signed by ``carol@security`` when the rig has keys, else with a test promotion verifier that
accepts any request (``tests.hunt_fakes.accept_promotion``)."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from bladerunner.approval import sshsig
from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.engine.operator import Operations, operator_handlers
from bladerunner.engine.sessions import (
    MAX_SESSIONS,
    EngineParts,
    EngineSessions,
    engine_handlers,
)
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.doubles import FakeContainmentChecker, make_spies
from bladerunner.policy.engine import CancelSender, NoContainmentChecker, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import Proposal, Verdict
from tests.detector_events import PROFILE_BYTES
from tests.hunt_fakes import accept_promotion
from tests.test_engine_sessions import controller_event
from tests.test_policy_engine import REPO_POLICIES, MemoryNonces, signed_policy
from tests.test_policy_grants import with_scope

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
URL = "http://127.0.0.1:9"
UID = "0f6c2b1e-1111-4a2b-9c3d-0123456789ab"
WHY = "the agent is copying credentials out right now"
WHY_SHA = hashlib.sha256(WHY.encode("utf-8")).hexdigest()
ACTION_OF = {1: "suspend", 2: "isolate_network", 3: "revoke_access", 4: "terminate"}


# The line of ``containment_active`` of the rig's one containment, while it holds.
CONTAINED = {
    "decision_id": "dc-1",
    "rung": 4,
    "action": "terminate",
    "target_uid": "0f6c2b1e-1111-4a2b-9c3d-0123456789ab",
    "status": "verified",
}


class OperatorRig:
    """``handlers`` is what the engine socket answers: its own and the operator's."""

    def __init__(
        self,
        tmp_path: Path,
        keys: Mapping[str, Path] | None = None,
        *,
        checker: Any = None,
        run: Callable[[Callable[[], None]], None] | None = None,
        extension_verifiers: Any = None,
        promotion_verifiers: Any = None,
        releaser: Any = None,
        granted: Callable[[str], tuple[bool, str]] = lambda action: (True, "granted"),
        max_sessions: int = MAX_SESSIONS,
        **session_options: Any,
    ) -> None:
        self.keys = dict(keys or {})
        self.policy: Policy = _kind_policy(tmp_path, self.keys)
        self.root = tmp_path / "evidence"
        self.spies = make_spies()
        self.releaser = releaser  # what carries a signed release to the actuator
        self.nonces = MemoryNonces()
        self.granted = granted  # what the granter answers, by action
        self.grants = GrantSender(
            K_GRANT,
            URL,
            post=lambda url, e, t: with_scope(e, self.granted(json.loads(e)["order"]["action"])),
        )
        self.grants.start()
        self.resolver = StaticTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
        self.checker = checker if checker is not None else NoContainmentChecker()

        def verifier_of(policy: Policy, resolver: Any) -> ApprovalVerifier:
            return ApprovalVerifier(
                policy.signers_path,
                policy.signers,
                policy.signer_roles,
                self.nonces,
                resolver,
                max_validity=policy.approval_validity,
                two_person_rungs=policy.two_person_rungs,
            )

        def promotions(session: Any) -> Any:
            if not self.keys:
                return accept_promotion
            return verifier_of(self.policy, self.resolver).promotion_verifier(session)

        def releases(session: Any) -> Any:
            return verifier_of(self.policy, self.resolver).release_verifier(session)

        def factory(parts: EngineParts) -> PolicyEngine:
            verifier = verifier_of(parts.policy, parts.resolver)
            return PolicyEngine(
                parts.policy,
                list(self.spies.values()),
                verifier,
                self.checker,
                parts.clock,
                order_key=K_ACT,
                cancel_sender=parts.cancel_sender,
                grant_sender=parts.grant_sender,
                releaser=self.releaser,
            )

        self.sessions = EngineSessions(
            policy=self.policy,
            evidence_root=self.root,
            cluster="local",
            resolver=self.resolver,
            cancel_sender=CancelSender(K_ACT, URL),
            grant_sender=self.grants,
            engine_factory=factory,
            extension_verifiers=extension_verifiers,
            promotion_verifiers=promotion_verifiers or promotions,
            release_verifiers=releases if self.keys else None,
            max_sessions=max_sessions,
            **session_options,
        )
        self.operations = Operations(self.sessions, run=run or (lambda job: job()))
        self.handlers = {**engine_handlers(self.sessions), **operator_handlers(self.operations)}

    def close(self) -> None:
        self.grants.close()

    def call(self, op: str, /, **args: object) -> Any:
        return self.handlers[op](args)

    def open_one(self, **changes: object) -> str:
        """Open a session in ``observe``, its sensors not ready yet."""
        args: dict[str, object] = {
            "namespace": "agents",
            "kind": "Pod",
            "name": "suspect-0",
            "ttl_s": 1800,
            "mode": "observe",
            "policy": None,
            "actor": "alice",
            **changes,
        }
        return str(self.call("session.open", **args)["session_id"])

    def start(self, mode: str = "enforce", **changes: object) -> str:
        """Open a session in ``observe``; for ``enforce``, promote it (ADR-015)."""
        session_id = self.open_one(**changes)
        self.call("session.sensors_ready", session_id=session_id)
        if mode == "enforce":
            self.promote(session_id)
        return session_id

    def promote(self, session_id: str) -> dict[str, Any]:
        """Promote the session to ``enforce`` through the socket, signed by carol (with keys)."""
        asked = self.call("session.promotion_request", session_id=session_id, actor="carol")
        request = str(asked["request"])
        signatures = (
            self.sign(request, "carol@security")
            if self.keys
            else ["-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----\n"]
        )
        promoted: dict[str, Any] = self.call(
            "session.promote",
            session_id=session_id,
            actor="carol",
            request=request,
            signatures=signatures,
        )
        assert promoted["mode"] == "enforce"
        return promoted

    def propose(self, session_id: str, rung: int = 4) -> str:
        """Play the proposer: one observation, then a proposal citing it (a signed skip)."""
        citation = self.sessions.record(session_id, "netflow", "observation", controller_event())
        engine = self.sessions.engine(session_id)
        assert engine is not None
        from bladerunner.hunt.proposals import TargetRef

        skip = rung > 1
        proposal = Proposal(
            action=ACTION_OF[rung],
            rung=rung,
            target=TargetRef(
                cluster="local", namespace="agents", kind="Pod", name="suspect-0", uid=UID
            ),
            evidence_refs=(citation,),
            skip_from_rung=0 if skip else None,
            justification_sha256=WHY_SHA if skip else None,
            corroborations=(
                (Verdict(detector="egress_burst", verdict="suspicious", evidence_refs=(citation,)),)
                if rung >= 3
                else ()
            ),
            skip_justification=WHY if skip else None,
        )
        return engine.propose(proposal).proposal_id

    def sign(self, request: str, *principals: str) -> list[str]:
        data = request.encode("ascii")
        return [sshsig.sign(data, self.keys[p]).decode("ascii") for p in principals]

    def events(self, session_id: str, type: str, source: str = "session") -> list[dict[str, Any]]:
        found = []
        for name in sorted((self.root / session_id / "events").iterdir()):
            event = json.loads(name.read_bytes())
            if event.get("source") == source and event.get("type") == type:
                found.append(event["payload"])
        return found


def actions_accepted(rig: OperatorRig, session_id: str) -> list[dict[str, Any]]:
    """The ``approval_accepted`` events of actions: a session in ``enforce`` also has its
    promotion's (``promote_enforce``)."""
    accepted = rig.events(session_id, "approval_accepted")
    return [event for event in accepted if event.get("action") != "promote_enforce"]


def _kind_policy(tmp_path: Path, keys: Mapping[str, Path]) -> Policy:
    """The policy as deploy/kind/up.sh mounts it: ``policies/`` with the arena's detector profile,
    and the signers of ``keys`` if there is any."""
    folder = tmp_path / "policies"
    if keys:
        signed_policy(tmp_path, keys)
    else:
        shutil.copytree(REPO_POLICIES, folder, dirs_exist_ok=True)
    (folder / "detectors.json").write_bytes(PROFILE_BYTES)
    return load_policy(folder)


__all__ = ["FakeContainmentChecker", "OperatorRig", "actions_accepted"]
