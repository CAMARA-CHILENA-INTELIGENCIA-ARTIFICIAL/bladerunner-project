# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the deployment's processes share (ADR-014, D5 to D9, as amended on 2026-12-10).

Each process has its own entry module, so the static checks can tell who builds what:

* ``bladerunner-controller`` -> ``bladerunner.controller.controller_process``: the container
  with the ServiceAccount token and no key. Resolver, sensor ingest (normalizer and the
  per-session redaction worker), the operator's socket.
* ``bladerunner-engine`` -> ``bladerunner.engine.engine_process``: the container with the keys
  and no token. Sessions, policy engines, verifier, nonces, evidence and ``CancelSender``.
* ``bladerunner-granter`` -> ``bladerunner.controller.granter_process`` (``K_grant``).
* ``bladerunner-actuator`` -> ``bladerunner.controller.actuator_process`` (``K_act``).
* ``bladerunner-ctl`` -> ``bladerunner.controller.ctl``: the operator's stdlib command inside
  the controller container.

Each main takes ``--config <file>`` and nothing from the environment but the API server's
address, which Kubernetes sets for every pod. Anything missing or malformed (config, key, signer
config, policy, ServiceAccount files) prints why and exits 2 with nothing served: fail closed.
The running process stops on SIGTERM or SIGINT. Its log is the one of ``bladerunner.log_lines``:
nothing that a process does waits for it, nor does its end.
"""

from __future__ import annotations

import argparse
import http.server
import signal
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol, TypeVar

from bladerunner.controller.server import ControlServer, allow_uids, unix_listener
from bladerunner.controller.wire import Handler
from bladerunner.k8s.client import DEFAULT_TIMEOUT_S, ApiConfig, KubeClient
from bladerunner.log_lines import install, last_lines

# The engine's and the resolver's sockets are shared between the two containers of the
# controller pod through its fsGroup; each answers only the other container's uid.
ENGINE_SOCKET_MODE = 0o660
RESOLVER_SOCKET_MODE = 0o660
CONTROL_SOCKET_MODE = 0o600

ClientFactory = Callable[[Mapping[str, str]], Any]
S = TypeVar("S")


def in_cluster_client(
    env: Mapping[str, str], *, timeout_s: float = DEFAULT_TIMEOUT_S
) -> KubeClient:
    """A client with the pod's ServiceAccount token and CA, over verified TLS."""
    return KubeClient(replace(ApiConfig.in_cluster(env), timeout_s=timeout_s))


class Runtime(Protocol):
    def start(self) -> None: ...
    def stop(self) -> None: ...


@dataclass
class SocketService:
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
    except Exception as exc:  # noqa: BLE001 - anything at start is a refusal to start (M9)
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
    install()  # before anything of the process runs, and until it ends
    try:
        try:
            runtime = build(load(args.config))
        except Exception as exc:  # noqa: BLE001 - anything at startup is a refusal to start
            return _refuse(exc)
        return run(runtime)
    finally:
        last_lines()
