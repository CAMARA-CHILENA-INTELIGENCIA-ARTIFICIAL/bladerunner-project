# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The process entry points (C16; ADR-014, D5 to D9): ``bladerunner-controller``,
``bladerunner-engine``, ``bladerunner-granter`` and ``bladerunner-actuator``.

Each reads one JSON config whose path it is given, reads its keys from mounted files, and fails
closed (exit 2, nothing served) on anything missing. The engine starts its signer from the
immutable ConfigMap file before anything else; the controller's resolver takes the cluster name
from its config."""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import tomllib

from bladerunner import log_lines
from bladerunner.approval import sshsig
from bladerunner.controller import processes
from bladerunner.controller.actuator_process import build_actuator
from bladerunner.controller.actuator_process import main as actuator_main
from bladerunner.controller.controller_process import build_controller
from bladerunner.controller.controller_process import main as controller_main
from bladerunner.controller.granter_process import build_granter
from bladerunner.controller.granter_process import main as granter_main
from bladerunner.controller.processes import run
from bladerunner.controller.settings import (
    ActuatorSettings,
    ControllerSettings,
    EngineSettings,
    GranterSettings,
)
from bladerunner.engine import engine_process
from bladerunner.engine.engine_process import build_engine
from bladerunner.engine.engine_process import main as engine_main
from bladerunner.hunt.proposals import TargetRef
from bladerunner.log_lines import LINES
from bladerunner.policy.capability import (
    KIND_ACT,
    KIND_GRANT,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.checker import GranterChecker
from bladerunner.policy.engine import CancelSender
from tests.k8s_fakes import ContainSpy, SpyClient, act_parts

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "policies"
POSIX_SOCKETS = hasattr(socket, "AF_UNIX") and os.name == "posix"
K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
# What the actuator process needs for ``suspend``: the stopper by digest and the nodes' ptrace_scope.
SUSPEND = {"stopper_image": "bladerunner-pod-stopper@sha256:" + "a" * 64, "ptrace_scope": 1}


@pytest.fixture(autouse=True)
def the_log_is_given_back(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A process keeps its log until it ends (``log_lines.install``); this one goes on."""
    undo: list[Callable[[], None]] = []
    monkeypatch.setattr(processes, "install", lambda: undo.append(log_lines.install()))
    yield
    for one in reversed(undo):
        one()


@pytest.fixture(autouse=True)
def _forget_signer() -> Any:
    yield
    sshsig._forget_binary()


def _keys(path: Path) -> OrderKey:
    return {"k_act": K_ACT, "k_grant": K_GRANT}[path.name]


def _write(tmp_path: Path, name: str, value: object) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _ssh_keygen(tmp_path: Path) -> str:
    return str(tmp_path / "bin" / "ssh-keygen")  # absolute on every system; checked at first use


def _signer(tmp_path: Path) -> Path:
    return _write(tmp_path, "signer.json", {"ssh_keygen": _ssh_keygen(tmp_path)})


def _engine_settings(tmp_path: Path, **changes: object) -> EngineSettings:
    fields = {
        "policy_dir": str(POLICIES),
        "signer_config": str(_signer(tmp_path)),
        "k_act_file": str(tmp_path / "k_act"),
        "k_grant_file": str(tmp_path / "k_grant"),
        "actuator_url": "http://127.0.0.1:9",
        "granter_url": "http://127.0.0.1:9",
        "engine_socket": str(tmp_path / "engine.sock"),
        "cluster": "kind-bladerunner",
        "evidence_dir": str(tmp_path / "evidence"),
        "resolver_socket": str(tmp_path / "resolver.sock"),
        "controller_uid": os.getuid() if hasattr(os, "getuid") and os.getuid() else 10001,
        **changes,
    }
    return EngineSettings.load(_write(tmp_path, "engine.json", fields))


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


# --- the engine ------------------------------------------------------------------------------


def test_the_engine_starts_its_signer_first_from_the_configmap_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    steps: list[str] = []
    real_start, real_policy = engine_process.start_signer, engine_process.load_policy

    def start_signer(path: Path) -> Any:
        steps.append("signer")
        return real_start(path)

    def load_policy(path: Path) -> Any:
        steps.append("policy")
        return real_policy(path)

    def load_key(path: Path) -> OrderKey:
        steps.append(path.name)
        return _keys(path)

    monkeypatch.setattr(engine_process, "start_signer", start_signer)
    monkeypatch.setattr(engine_process, "load_policy", load_policy)
    settings = _engine_settings(tmp_path)
    runtime = build_engine(settings, load_key=load_key)
    assert steps == ["signer", "policy", "k_act", "k_grant"]
    assert runtime.signer.config_path == Path(settings.signer_config)
    assert sshsig.configured_path() == _ssh_keygen(tmp_path)
    assert type(runtime.cancel_sender) is CancelSender


def test_the_engine_refuses_to_start_without_its_signer_config(tmp_path: Path) -> None:
    loaded: list[Path] = []
    settings = _engine_settings(tmp_path, signer_config=str(tmp_path / "absent.json"))
    with pytest.raises(ValueError):  # SignerConfigError
        build_engine(settings, load_key=lambda path: loaded.append(path) or K_ACT)
    assert loaded == []  # no key was read


def test_the_engine_main_exits_2_on_a_malformed_signer_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad-signer.json"
    bad.write_text('{"ssh_keygen": "relative"}', encoding="utf-8")
    settings = _engine_settings(tmp_path, signer_config=str(bad))
    config = _write(tmp_path, "engine2.json", {**_fields(settings)})
    assert engine_main(["--config", str(config)]) == 2
    assert "refusing to start" in capsys.readouterr().err


def _fields(settings: Any) -> dict[str, object]:
    values = dict(vars(settings))
    for name, value in values.items():
        if isinstance(value, frozenset):
            values[name] = sorted(value)
    return values


# --- the controller --------------------------------------------------------------------------


def _controller_settings(
    tmp_path: Path, cluster: str = "kind-bladerunner", engine_uid: int = 10002
) -> ControllerSettings:
    fields = {
        "cluster": cluster,
        "policy_dir": str(POLICIES),
        "control_socket": str(tmp_path / "control.sock"),
        "engine_socket": str(tmp_path / "engine.sock"),
        "resolver_socket": str(tmp_path / "resolver.sock"),
        "engine_uid": engine_uid,
        "sensor_image": "bladerunner-pod-sensor@sha256:" + "ab" * 32,
    }
    return ControllerSettings.load(_write(tmp_path, "controller.json", fields))


def test_the_resolver_takes_the_cluster_name_from_the_config(tmp_path: Path) -> None:
    spy = SpyClient()
    runtime = build_controller(
        _controller_settings(tmp_path, "prod-east"), env={}, client_factory=lambda env: spy
    )
    elsewhere = TargetRef(cluster="local", namespace="agents", kind="Pod", name="a", uid=UID)
    assert runtime.resolver.current_uid(elsewhere) is None
    assert spy.calls == []  # another cluster: nothing is asked
    assert runtime.handlers["ping"]({}) == {"process": "controller", "cluster": "prod-east"}
    status = runtime.handlers["status"]({})  # no engine listening: unreachable, not a crash
    assert status == {"process": "controller", "cluster": "prod-east", "engine": "unreachable"}


def test_the_controller_fails_closed_without_the_service_account(tmp_path: Path) -> None:
    with pytest.raises(Exception) as raised:
        build_controller(_controller_settings(tmp_path), env={})
    assert type(raised.value).__name__ == "KubeError"


# --- the granter and the actuator --------------------------------------------------------------


def _post(port: int, envelope: bytes) -> Any:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("POST", "/v1/orders", body=envelope)
        return json.loads(connection.getresponse().read())
    finally:
        connection.close()


def test_the_actuator_process_serves_orders_signed_with_k_act(tmp_path: Path) -> None:
    port = _free_port()
    settings = ActuatorSettings.load(
        _write(
            tmp_path,
            "actuator.json",
            {
                "k_act_file": "/keys/k_act",
                "listen_host": "127.0.0.1",
                "listen_port": port,
                **SUSPEND,
            },
        )
    )
    spy = ContainSpy(pod=(POD.namespace, POD.name, POD.uid))
    runtime = build_actuator(settings, env={}, load_key=_keys, client_factory=lambda env: spy)
    runtime.start()
    try:
        order = new_order(
            kind=KIND_ACT,
            session_id="hs-0123456789abcdef",
            decision_id="dc-1",
            action="isolate_network",
            target=POD,
            now=__import__("time").time() + 1,  # never before the actuator started
            **act_parts(POD),
        )
        assert _post(port, sign_order(K_ACT, order)) == {
            "ok": True,
            "detail": "isolation_applied",
            "notes": [
                "isolation_policy_applied",
                "quarantine_label_applied",
                "established_connections_may_persist",
                "isolation_not_verified",
            ],
        }
        legacy = new_order(
            kind=KIND_ACT,
            session_id="hs-0123456789abcdef",
            decision_id="dc-2",
            action="quarantine_label_test",
            target=POD,
            now=__import__("time").time() + 1,
            **act_parts(POD),
        )  # the test label is no action of the deployed actuator
        assert _post(port, sign_order(K_ACT, legacy)) == {"ok": False, "detail": "unknown_action"}
        suspend = new_order(
            kind=KIND_ACT,
            session_id="hs-0123456789abcdef",
            decision_id="dc-3",
            action="suspend",
            target=POD,
            now=__import__("time").time() + 1,
            ttl_s=50,
            **act_parts(POD),
        )  # rung 1 is served too: here the label never shows on the read back
        answer = _post(port, sign_order(K_ACT, suspend))
        assert (answer["ok"], answer["detail"]) == (False, "partial_isolation_not_in_place")
    finally:
        runtime.stop()
    assert [call[0] for call in spy.calls] == ["POST", "PATCH", "POST", "PATCH"]


def test_the_granter_process_serves_orders_signed_with_k_grant(tmp_path: Path) -> None:
    port = _free_port()
    settings = GranterSettings.load(
        _write(
            tmp_path,
            "granter.json",
            {
                "k_grant_file": "/keys/k_grant",
                "namespaces": ["agents"],
                "listen_host": "127.0.0.1",
                "listen_port": port,
            },
        )
    )
    spy = SpyClient(
        {"/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings": {"items": []}}
    )
    runtime = build_granter(settings, env={}, load_key=_keys, client_factory=lambda env: spy)
    runtime.start()
    try:
        order = new_order(
            kind=KIND_GRANT,
            session_id="hs-0123456789abcdef",
            decision_id=None,
            action="revoke",
            target=POD,
            now=__import__("time").time() + 1,  # never before the granter started
        )
        assert _post(port, sign_order(K_GRANT, order)) == {"ok": True, "detail": "revoked"}
        assert _post(port, sign_order(K_ACT, order)) == {"ok": False, "detail": "bad_mac"}
    finally:
        runtime.stop()


@pytest.mark.parametrize(
    ("env", "answer"),
    [({}, "cchia_off"), ({"BLADERUNNER_CCHIA": "on"}, "no_cchia_binding")],
)
def test_the_granter_process_issues_cchias_token_only_when_told_that_cchia_is_on(
    tmp_path: Path, env: dict[str, str], answer: str
) -> None:
    port = _free_port()
    fields = {"k_grant_file": "/keys/k_grant", "namespaces": ["agents"]}
    fields = {**fields, "listen_host": "127.0.0.1", "listen_port": port}
    settings = GranterSettings.load(_write(tmp_path, "granter.json", fields))
    spy = SpyClient(
        {"/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings": {"items": []}}
    )
    runtime = build_granter(settings, env=env, load_key=_keys, client_factory=lambda env: spy)
    runtime.start()
    try:
        order = new_order(
            kind=KIND_GRANT,
            session_id="hs-0123456789abcdef",
            decision_id=None,
            action="cchia_token",
            target=POD,
            now=__import__("time").time() + 1,
        )
        assert _post(port, sign_order(K_GRANT, order))["detail"] == answer
    finally:
        runtime.stop()


def test_the_granter_process_reaps_the_session_bindings_of_its_namespaces(tmp_path: Path) -> None:
    settings = GranterSettings.load(
        _write(
            tmp_path,
            "granter.json",
            {
                "k_grant_file": "/keys/k_grant",
                "namespaces": ["agents"],
                "listen_host": "127.0.0.1",
                "listen_port": _free_port(),
            },
        )
    )
    collection = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings"
    expired = {
        "metadata": {
            "name": "br-hs-0123456789abcdef-observe",
            "uid": "1111-0001",
            "creationTimestamp": "2020-01-01T00:00:00Z",
            "annotations": {"bladerunner.io/expires-at": "2020-01-01T01:00:00Z"},
        },
        "roleRef": {"kind": "ClusterRole", "name": "bladerunner-session-observe"},
    }
    spy = SpyClient({collection: {"items": [expired]}})
    runtime = build_granter(settings, env={}, load_key=_keys, client_factory=lambda env: spy)
    assert runtime.reaper.period_s == 15  # type: ignore[attr-defined]
    runtime.start()  # the first sweep runs at start, then every 15 s
    try:
        deadline = __import__("time").monotonic() + 5
        while not any(call[0] == "DELETE" for call in spy.calls):
            assert __import__("time").monotonic() < deadline, spy.calls
            __import__("time").sleep(0.01)
    finally:
        runtime.stop()
    assert ("DELETE", f"{collection}/br-hs-0123456789abcdef-observe") in [
        call[:2] for call in spy.calls
    ]


# --- the mains -------------------------------------------------------------------------------


@pytest.mark.parametrize("main", [controller_main, engine_main, granter_main, actuator_main])
def test_each_main_fails_closed_on_a_missing_or_bad_config(
    main: Callable[[list[str]], int], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--config", str(tmp_path / "absent.json")]) == 2
    assert main(["--config", str(_write(tmp_path, "empty.json", {}))]) == 2
    err = capsys.readouterr().err
    assert err.count("refusing to start") == 2


def test_a_main_needs_its_config_argument() -> None:
    with pytest.raises(SystemExit) as raised:
        granter_main([])
    assert raised.value.code == 2


def test_run_starts_waits_and_stops(tmp_path: Path) -> None:
    events: list[str] = []

    class Runtime:
        def start(self) -> None:
            events.append("start")

        def stop(self) -> None:
            events.append("stop")

    assert run(Runtime(), wait=lambda: events.append("wait")) == 0
    assert events == ["start", "wait", "stop"]


def test_run_exits_2_when_the_runtime_cannot_start(capsys: pytest.CaptureFixture[str]) -> None:
    class Runtime:
        def start(self) -> None:
            raise OSError("Unix sockets are POSIX only")

        def stop(self) -> None:
            raise AssertionError("never started")

    assert run(Runtime(), wait=lambda: None) == 2
    assert "refusing to start" in capsys.readouterr().err


def test_the_existing_cli_is_kept_next_to_the_process_scripts() -> None:
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "scripts"
    ]
    assert scripts["bladerunner"] == "bladerunner.cli:app"
    for main in (controller_main, engine_main, granter_main, actuator_main):
        assert callable(main)


# --- POSIX only: the Unix sockets of the controller pod ----------------------------------------


@pytest.mark.skipif(not POSIX_SOCKETS, reason="Unix sockets: run in the Linux container")
def test_the_engine_and_controller_serve_their_unix_sockets(tmp_path: Path) -> None:
    from bladerunner.controller.server import unix_client
    from bladerunner.controller.wire import call
    from bladerunner.engine.resolver import ResolverUnavailable

    euid = os.geteuid()
    engine = build_engine(_engine_settings(tmp_path, controller_uid=euid), load_key=_keys)
    pod = {"kind": "Pod", "metadata": {"name": "agent-0", "namespace": "agents", "uid": UID}}
    spy = SpyClient({"/api/v1/namespaces/agents/pods/agent-0": pod})
    controller = build_controller(
        _controller_settings(tmp_path, engine_uid=euid), env={}, client_factory=lambda env: spy
    )
    engine.start()
    controller.start()
    try:
        with unix_client(tmp_path / "engine.sock", 5.0) as conn:
            assert call(conn, "ping")["process"] == "engine"  # type: ignore[index]
        with unix_client(tmp_path / "control.sock", 5.0) as conn:
            assert call(conn, "status") == {
                "process": "controller",
                "cluster": "kind-bladerunner",
                "engine": {
                    "sessions": [],
                    "pending_revokes": [],
                    "orphans": [],
                    "orphans_total": 0,
                    "cchia": "off",
                    "log_lines_dropped": LINES.dropped,
                },
            }
        assert (os.stat(tmp_path / "control.sock").st_mode & 0o777) == 0o600
        assert (os.stat(tmp_path / "engine.sock").st_mode & 0o777) == 0o660
        assert (os.stat(tmp_path / "resolver.sock").st_mode & 0o777) == 0o660
        target = TargetRef(
            cluster="kind-bladerunner", namespace="agents", kind="Pod", name="agent-0", uid=UID
        )
        assert engine.sessions.resolver.current_uid(target) == UID  # over resolver.sock
        impostor = engine_process.controller_connector(tmp_path / "resolver.sock", euid + 1)
        with pytest.raises(ConnectionRefusedError):
            impostor()
        with pytest.raises(ResolverUnavailable):
            engine_process.RemoteTargetResolver(impostor).current_uid(target)
    finally:
        controller.stop()
        engine.stop()


@pytest.mark.skipif(POSIX_SOCKETS, reason="the refusal off POSIX")
def test_the_engine_cannot_serve_off_posix(tmp_path: Path) -> None:
    engine = build_engine(_engine_settings(tmp_path), load_key=_keys)
    assert run(engine, wait=lambda: None) == 2
    assert sys.platform == "win32" or not POSIX_SOCKETS


# --- the services' lifecycle, with a TCP listener standing for the Unix socket ------------------


class _PosixView:
    name = "posix"

    def geteuid(self) -> int:
        return 10001

    def __getattr__(self, name: str) -> Any:
        return getattr(os, name)


def test_the_socket_services_start_and_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.controller import server as server_module

    listeners: list[tuple[str, int]] = []

    def tcp_listener(path: Path, mode: int) -> socket.socket:
        listeners.append((path.name, mode))
        return socket.create_server(("127.0.0.1", 0))

    monkeypatch.setattr(processes, "unix_listener", tcp_listener)
    from bladerunner.controller import controller_process

    monkeypatch.setattr(controller_process, "os", _PosixView())
    monkeypatch.setattr(server_module, "peer_uid", lambda conn: 10001)
    engine = build_engine(_engine_settings(tmp_path, controller_uid=10001), load_key=_keys)
    controller = build_controller(
        _controller_settings(tmp_path), env={}, client_factory=lambda env: SpyClient()
    )
    assert run(engine, wait=lambda: None) == 0
    assert run(controller, wait=lambda: None) == 0
    assert listeners == [("engine.sock", 0o660), ("resolver.sock", 0o660), ("control.sock", 0o600)]
    assert engine.cancel_sender._stop.is_set()  # stopped with the engine
    assert engine.handlers["ping"]({})["process"] == "engine"  # type: ignore[index]


def test_a_runtime_never_started_stops_quietly(tmp_path: Path) -> None:
    build_engine(_engine_settings(tmp_path), load_key=_keys).stop()
    build_controller(
        _controller_settings(tmp_path), env={}, client_factory=lambda env: SpyClient()
    ).stop()


def test_the_wait_ends_on_sigterm(monkeypatch: pytest.MonkeyPatch) -> None:
    import signal as signal_module

    installed: dict[int, Any] = {}

    def install(signum: int, handler: Any) -> None:
        installed[signum] = handler
        if signum == signal_module.SIGINT:
            installed[signal_module.SIGTERM](signal_module.SIGTERM, None)

    monkeypatch.setattr(processes.signal, "signal", install)
    processes._wait_for_signal()
    assert set(installed) == {signal_module.SIGTERM, signal_module.SIGINT}


def test_a_main_that_starts_runs_until_its_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.controller import actuator_process

    monkeypatch.setattr(actuator_process, "load_order_key", _keys)
    monkeypatch.setattr(actuator_process, "in_cluster_client", lambda env, **_: SpyClient())
    monkeypatch.setattr(processes, "_wait_for_signal", lambda: None)
    config = _write(
        tmp_path,
        "actuator.json",
        {
            "k_act_file": "/keys/k_act",
            "listen_host": "127.0.0.1",
            "listen_port": _free_port(),
            **SUSPEND,
        },
    )
    assert actuator_main(["--config", str(config)]) == 0


def test_the_engine_builds_each_session_engine_from_the_policy_and_its_sender(
    tmp_path: Path,
) -> None:
    from datetime import timedelta

    engine = build_engine(_engine_settings(tmp_path), load_key=_keys)
    session = engine.sessions.open(
        namespace="agents",
        kind="Pod",
        name="agent-0",
        ttl=timedelta(minutes=5),
        opened_by="alice",
    )
    policy_engine = engine.sessions.engine(session.info.session_id)
    assert policy_engine is not None
    assert policy_engine._cancel_sender is engine.cancel_sender
    checker = policy_engine._checker
    assert type(checker) is GranterChecker and checker._reader is engine.grant_sender
    assert engine.handlers["status"]({}) == {
        "sessions": [{"session_id": session.info.session_id, "state": session.state.value}],
        "pending_revokes": [],
        "orphans": [],
        "orphans_total": 0,
        "cchia": "off",
        "log_lines_dropped": LINES.dropped,
    }


def test_every_session_the_engine_opens_records_its_signer_config(tmp_path: Path) -> None:
    """The plan (C6a), docs/operators.md and SECURITY.md: the signer path is in session.json."""
    from datetime import timedelta

    settings = _engine_settings(tmp_path)
    engine = build_engine(settings, load_key=_keys)
    session = engine.sessions.open(
        namespace="agents", kind="Pod", name="agent-0", ttl=timedelta(minutes=5), opened_by="alice"
    )
    assert session.info.signer_config == settings.signer_config
    recorded = json.loads(
        (Path(settings.evidence_dir) / session.info.session_id / "session.json").read_text("utf-8")
    )
    assert recorded["signer_config"] == settings.signer_config


def test_the_controller_talks_only_to_an_engine_socket_served_by_engine_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Final review CR M7: as the engine checks the controller's uid on resolver.sock, the
    controller checks the engine's on engine.sock (``SO_PEERCRED``) before it sends anything."""
    from bladerunner.controller import controller_process
    from bladerunner.controller import server as server_module

    far_ends: list[socket.socket] = []

    def client(path: Path, timeout_s: float) -> socket.socket:
        near, far = socket.socketpair()
        near.settimeout(timeout_s)
        far_ends.append(far)
        return near

    monkeypatch.setattr(server_module, "unix_client", client)
    monkeypatch.setattr(controller_process, "unix_client", client, raising=False)
    monkeypatch.setattr(server_module, "peer_uid", lambda conn: 4242)  # not engine_uid
    controller = build_controller(
        _controller_settings(tmp_path, engine_uid=10002),
        env={},
        client_factory=lambda env: SpyClient(),
    )
    try:
        assert controller.handlers["status"]({})["engine"] == "unreachable"  # type: ignore[index]
        assert far_ends
        for far in far_ends:
            far.settimeout(1.0)
            assert far.recv(1024) == b"", "a request reached a server that is not the engine"
    finally:
        for far in far_ends:
            far.close()


def test_only_the_actuators_client_has_the_short_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.k8s.client import DEFAULT_TIMEOUT_S, ApiConfig
    from bladerunner.policy.capability import ACTUATOR_CLIENT_TIMEOUT_S

    made: list[float] = []

    def client(config: ApiConfig) -> SpyClient:
        made.append(config.timeout_s)
        return SpyClient()

    monkeypatch.setattr(processes, "KubeClient", client)
    env = {"KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "443"}
    listen = {"listen_host": "127.0.0.1", "listen_port": _free_port()}
    actuator = {"k_act_file": "/keys/k_act", **listen, **SUSPEND}
    granter = {"k_grant_file": "/keys/k_grant", "namespaces": ["agents"], **listen}
    runtimes: list[Callable[[], Any]] = [
        lambda: build_actuator(
            ActuatorSettings.load(_write(tmp_path, "actuator.json", actuator)),
            env=env,
            load_key=_keys,
        ),
        lambda: build_granter(
            GranterSettings.load(_write(tmp_path, "granter.json", granter)),
            env=env,
            load_key=_keys,
        ),
    ]
    for build in runtimes:
        runtime = build()
        runtime.start()  # a server that never started cannot be stopped
        runtime.stop()
    assert made == [ACTUATOR_CLIENT_TIMEOUT_S, DEFAULT_TIMEOUT_S]
