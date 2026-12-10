# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The entry points of the deployment's processes (ADR-014, D5 to D9).

Four console scripts, one per process, all in the one ``bladerunner`` image:

* ``bladerunner-controller``: container ``controller`` of the ``bladerunner-controller`` pod,
  the only one that mounts the ServiceAccount token. It reads the cluster (``get``, ``list``,
  ``watch`` at rest) through the resolver, whose cluster name comes from its config; holds the
  sessions, each with its own redaction worker (``controller.sessions``); and serves the local
  socket the operator's CLI reaches with ``kubectl exec`` (D9; the commands are C18). It mounts
  no capability key.
* ``bladerunner-engine``: container ``engine`` of the same pod, without a token. It starts the
  signer from the immutable ConfigMap file (``bladerunner.config.start_signer``) before
  anything else, so a missing or malformed file stops it; then loads the policy, reads ``K_act``
  and ``K_grant`` from their mounted files, and runs the ``CancelSender`` that posts a signed
  ``cancel`` to the actuator for each order an abort cancels (D7). It serves a Unix socket in
  an ``emptyDir`` that answers the controller's uid only.
* ``bladerunner-granter``: its own Deployment; the ``K_grant`` receiver (``k8s.granter``).
* ``bladerunner-actuator``: its own Deployment; the ``K_act`` receiver (``k8s.actuator``), with
  the quarantine label test action only.

Each takes ``--config <file>`` and nothing from the environment but the API server's address,
which Kubernetes sets for every pod. Anything missing or malformed (config, key, signer config,
policy, ServiceAccount files) prints why and exits 2 with nothing served: fail closed. The
running process stops on SIGTERM or SIGINT.

What is still to come: binding a policy engine to each session over the controller-engine
socket and the operator commands (C18), the binding shape and reaper of the granter (C17).
"""

from __future__ import annotations

import argparse
import http.server
import os
import signal
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypeVar

from bladerunner.config import SignerConfig, start_signer
from bladerunner.controller.files import load_order_key
from bladerunner.controller.server import ControlServer, allow_uids, unix_listener
from bladerunner.controller.sessions import SessionRegistry
from bladerunner.controller.settings import (
    ActuatorSettings,
    ControllerSettings,
    EngineSettings,
    GranterSettings,
)
from bladerunner.controller.wire import Handler
from bladerunner.k8s.actuator import QuarantineLabelActuator
from bladerunner.k8s.actuator import make_server as actuator_server
from bladerunner.k8s.client import ApiConfig, KubeClient
from bladerunner.k8s.granter import Granter
from bladerunner.k8s.granter import make_server as granter_server
from bladerunner.k8s.resolver import KubeTargetResolver
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.engine import CancelSender
from bladerunner.policy.loader import Policy, load_policy

# The engine's socket is shared with the controller container through the pod's fsGroup.
ENGINE_SOCKET_MODE = 0o660
CONTROL_SOCKET_MODE = 0o600

KeyLoader = Callable[[Path], OrderKey]
ClientFactory = Callable[[Mapping[str, str]], Any]
S = TypeVar("S")


def in_cluster_client(env: Mapping[str, str]) -> KubeClient:
    """A client with the pod's ServiceAccount token and CA, over verified TLS."""
    return KubeClient(ApiConfig.in_cluster(env))


class Runtime(Protocol):
    def start(self) -> None: ...
    def stop(self) -> None: ...


@dataclass
class _SocketService:
    """A ``ControlServer`` on a Unix socket, in a thread."""

    path: str
    mode: int
    handlers: Mapping[str, Handler]
    uids: frozenset[int]
    _server: ControlServer | None = field(default=None, init=False)
    _thread: threading.Thread | None = field(default=None, init=False)

    def start(self) -> None:
        listener = unix_listener(Path(self.path), self.mode)
        self._server = ControlServer(listener, self.handlers, authorize=allow_uids(self.uids))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        if self._thread is not None:
            self._thread.join(5)


@dataclass
class EngineRuntime:
    settings: EngineSettings
    signer: SignerConfig
    policy: Policy
    k_act: OrderKey
    k_grant: OrderKey
    cancel_sender: CancelSender
    handlers: dict[str, Handler]
    _socket: _SocketService | None = field(default=None, init=False)

    def start(self) -> None:
        self._socket = _SocketService(
            self.settings.engine_socket,
            ENGINE_SOCKET_MODE,
            self.handlers,
            frozenset({self.settings.controller_uid}),
        )
        self._socket.start()
        self.cancel_sender.start()

    def stop(self) -> None:
        if self._socket is not None:
            self._socket.stop()
        self.cancel_sender.close()


def build_engine(settings: EngineSettings, *, load_key: KeyLoader | None = None) -> EngineRuntime:
    """The engine process: its signer first, then the policy and the keys."""
    load_key = load_key or load_order_key
    signer = start_signer(Path(settings.signer_config))  # before any verifier: fail closed
    policy = load_policy(Path(settings.policy_dir))
    k_act = load_key(Path(settings.k_act_file))
    k_grant = load_key(Path(settings.k_grant_file))
    sender = CancelSender(k_act, settings.actuator_url)

    def ping(args: Mapping[str, object]) -> object:
        return {"process": "engine", "policy_version": policy.version}

    return EngineRuntime(settings, signer, policy, k_act, k_grant, sender, {"ping": ping})


@dataclass
class ControllerRuntime:
    settings: ControllerSettings
    policy: Policy
    resolver: KubeTargetResolver
    registry: SessionRegistry
    handlers: dict[str, Handler]
    _socket: _SocketService | None = field(default=None, init=False)

    def start(self) -> None:
        euid = int(getattr(os, "geteuid")())  # noqa: B009 - POSIX only, as the socket
        self._socket = _SocketService(
            self.settings.control_socket, CONTROL_SOCKET_MODE, self.handlers, frozenset({euid})
        )
        self._socket.start()

    def stop(self) -> None:
        if self._socket is not None:
            self._socket.stop()


def build_controller(
    settings: ControllerSettings,
    *,
    env: Mapping[str, str],
    client_factory: ClientFactory | None = None,
) -> ControllerRuntime:
    """The controller process: the resolver on the configured cluster, the session registry
    with a redaction worker per session, and the CLI socket's handlers."""
    policy = load_policy(Path(settings.policy_dir))
    client = (client_factory or in_cluster_client)(env)
    resolver = KubeTargetResolver(client, cluster=settings.cluster, namespaces=policy.huntable)
    registry = SessionRegistry(
        policy=policy, evidence_root=Path(settings.evidence_dir), cluster=settings.cluster
    )

    def ping(args: Mapping[str, object]) -> object:
        return {"process": "controller", "cluster": settings.cluster}

    def sessions(args: Mapping[str, object]) -> object:
        return registry.summary()

    handlers: dict[str, Handler] = {"ping": ping, "sessions": sessions}
    return ControllerRuntime(settings, policy, resolver, registry, handlers)


@dataclass
class HttpRuntime:
    """A receiver (granter or actuator) served over HTTP in a thread."""

    server: http.server.ThreadingHTTPServer
    _thread: threading.Thread | None = field(default=None, init=False)

    def start(self) -> None:
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(5)


def build_granter(
    settings: GranterSettings,
    *,
    env: Mapping[str, str],
    load_key: KeyLoader | None = None,
    client_factory: ClientFactory | None = None,
) -> HttpRuntime:
    """The granter process: ``K_grant`` and its ServiceAccount's client."""
    key = (load_key or load_order_key)(Path(settings.k_grant_file))
    client = (client_factory or in_cluster_client)(env)
    granter = Granter(client, key, namespaces=settings.namespaces)
    return HttpRuntime(granter_server(granter, (settings.listen_host, settings.listen_port)))


def build_actuator(
    settings: ActuatorSettings,
    *,
    env: Mapping[str, str],
    load_key: KeyLoader | None = None,
    client_factory: ClientFactory | None = None,
) -> HttpRuntime:
    """The actuator process: ``K_act`` and its ServiceAccount's client."""
    key = (load_key or load_order_key)(Path(settings.k_act_file))
    actuator = QuarantineLabelActuator((client_factory or in_cluster_client)(env), key)
    return HttpRuntime(actuator_server(actuator, (settings.listen_host, settings.listen_port)))


def _refuse(error: BaseException) -> int:
    print(f"bladerunner: refusing to start: {type(error).__name__}: {error}", file=sys.stderr)
    return 2


def _wait_for_signal() -> None:
    stop = threading.Event()

    def handle(signum: int, frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    stop.wait()


def run(runtime: Runtime, *, wait: Callable[[], None] | None = None) -> int:
    """Start ``runtime``, wait for the signal to stop, and stop it. 2 if it cannot start."""
    try:
        runtime.start()
    except OSError as exc:
        return _refuse(exc)
    try:
        (wait or _wait_for_signal)()
    finally:
        runtime.stop()
    return 0


def _main(
    argv: Sequence[str] | None,
    prog: str,
    load: Callable[[Path], S],
    build: Callable[[S], Runtime],
) -> int:
    parser = argparse.ArgumentParser(prog=prog)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        runtime = build(load(args.config))
    except Exception as exc:  # noqa: BLE001 - anything at startup is a refusal to start
        return _refuse(exc)
    return run(runtime)


def controller_main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-controller",
        ControllerSettings.load,
        lambda settings: build_controller(settings, env=os.environ),
    )


def engine_main(argv: Sequence[str] | None = None) -> int:
    return _main(argv, "bladerunner-engine", EngineSettings.load, build_engine)


def granter_main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-granter",
        GranterSettings.load,
        lambda settings: build_granter(settings, env=os.environ),
    )


def actuator_main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-actuator",
        ActuatorSettings.load,
        lambda settings: build_actuator(settings, env=os.environ),
    )
