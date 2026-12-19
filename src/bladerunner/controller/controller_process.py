# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-controller``: container ``controller`` of the ``bladerunner-controller`` pod
(ADR-014 as amended on 2026-12-10).

The only container that mounts the ServiceAccount token, and it mounts no key: its config names
no key file and this module imports nothing that reads one. It does everything that touches the
suspect agent's data before it is an event:

* the ``KubeTargetResolver`` on the configured cluster, served to the engine on
  ``resolver_socket`` (answered only to ``engine_uid``);
* the sensor ingest (``controller.ingest``): normalizer and a redaction worker per session,
  sending each event to the engine's socket, whose server must run as ``engine_uid``
  (``engine_connector``); the pod sensor of each session (``controller.sensors``, TASK-014 E7):
  attached at the open with ``sensor_image``, its log read into that ingest until the session
  ends;
* the operator's socket (``control_socket``, its own uid only), which ``bladerunner-ctl``
  reaches with ``kubectl exec``: ``ping``, ``status`` and the operator's commands, relayed to the
  engine (``controller.operator``).
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from bladerunner.controller.ingest import Send, SensorIngest, engine_caller
from bladerunner.controller.operator import (
    CLOSE_DEADLINE_S,
    OPEN_DEADLINE_S,
    SIGNED_DEADLINE_S,
    operator_service,
)
from bladerunner.controller.processes import (
    CONTROL_SOCKET_MODE,
    RESOLVER_SOCKET_MODE,
    ClientFactory,
    SocketService,
    _main,
    in_cluster_client,
)
from bladerunner.controller.rpc import resolve_target_handler
from bladerunner.controller.sensors import PodSensors
from bladerunner.controller.server import checked_unix_client
from bladerunner.controller.settings import ControllerSettings
from bladerunner.controller.wire import Handler, RequestRefused, WireError
from bladerunner.k8s.resolver import KubeTargetResolver
from bladerunner.policy.loader import Policy, load_policy

STATUS_DEADLINE_S = 2.0
CONNECT_TIMEOUT_S = 5.0


def engine_connector(path: Path, engine_uid: int) -> Callable[[], socket.socket]:
    """Connections to the engine socket, refused unless its server runs as ``engine_uid``
    (``SO_PEERCRED``), as the engine checks the controller on ``resolver_socket``."""
    return lambda: checked_unix_client(path, engine_uid, CONNECT_TIMEOUT_S)


logger = logging.getLogger(__name__)
READER_RETRY_S = 2.0
READER_CHECK_S = 120.0  # how long the start's reader check waits for the engine


@dataclass
class ControllerRuntime:
    settings: ControllerSettings
    policy: Policy
    resolver: KubeTargetResolver
    ingest: SensorIngest
    handlers: dict[str, Handler]
    resolver_handlers: dict[str, Handler]
    forget_lost: Callable[[], None] = lambda: None
    _sockets: list[SocketService] = field(default_factory=list, init=False)

    def start(self) -> None:
        euid = int(getattr(os, "geteuid")())  # noqa: B009 - POSIX only, as the socket
        for service in (
            SocketService(
                self.settings.resolver_socket,
                RESOLVER_SOCKET_MODE,
                self.resolver_handlers,
                frozenset({self.settings.engine_uid}),
            ),
            SocketService(
                self.settings.control_socket, CONTROL_SOCKET_MODE, self.handlers, frozenset({euid})
            ),
        ):
            service.start()
            self._sockets.append(service)
        # A session left open by an earlier run of this container has nobody reading its
        # sensor: declared reader_lost and aborted once the engine answers (W7).
        threading.Thread(
            target=check_readers, args=(self.forget_lost,), name="reader-check", daemon=True
        ).start()

    def stop(self) -> None:
        for service in self._sockets:
            service.stop()


def build_controller(
    settings: ControllerSettings,
    *,
    env: Mapping[str, str],
    client_factory: ClientFactory | None = None,
    connect_engine: Callable[[], socket.socket] | None = None,
) -> ControllerRuntime:
    """The controller process: the resolver on the configured cluster, the sensor ingest to the
    engine, and the handlers of its two sockets."""
    policy = load_policy(Path(settings.policy_dir))
    client = (client_factory or in_cluster_client)(env)
    resolver = KubeTargetResolver(client, cluster=settings.cluster, namespaces=policy.huntable)
    connect = connect_engine or engine_connector(Path(settings.engine_socket), settings.engine_uid)
    to_engine: Send = engine_caller(connect)

    def ping(args: Mapping[str, object]) -> object:
        return {"process": "controller", "cluster": settings.cluster}

    def status(args: Mapping[str, object]) -> object:
        try:
            engine = engine_caller(connect, STATUS_DEADLINE_S)("status", {})
        except (WireError, RequestRefused, OSError):
            engine = "unreachable"
        return {"process": "controller", "cluster": settings.cluster, "engine": engine}

    ingest = SensorIngest(to_engine)
    sensors = PodSensors(client, ingest, settings.sensor_image)
    commands, forget_lost = operator_service(
        to_engine,
        engine_caller(connect, SIGNED_DEADLINE_S),
        ingest,
        sensors=sensors,
        open_send=engine_caller(connect, OPEN_DEADLINE_S),
        close_send=engine_caller(connect, CLOSE_DEADLINE_S),
    )
    return ControllerRuntime(
        settings,
        policy,
        resolver,
        ingest,
        {"ping": ping, "status": status, **commands},
        {"resolve_target": resolve_target_handler(resolver)},
        forget_lost,
    )


def check_readers(
    forget_lost: Callable[[], None], *, pause: Callable[[float], object] = time.sleep
) -> bool:
    """Run the controller's start check, tried again every ``READER_RETRY_S`` until the engine
    answers or ``READER_CHECK_S`` pass (the engine container may start after this one)."""
    waited = 0.0
    while True:
        try:
            forget_lost()
            return True
        except (RequestRefused, WireError, OSError) as exc:
            if waited + READER_RETRY_S > READER_CHECK_S:
                logger.error("the start's reader check was not made: %s", type(exc).__name__)
                return False
        pause(READER_RETRY_S)
        waited += READER_RETRY_S


def main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-controller",
        ControllerSettings.load,
        lambda settings: build_controller(settings, env=os.environ),
    )
