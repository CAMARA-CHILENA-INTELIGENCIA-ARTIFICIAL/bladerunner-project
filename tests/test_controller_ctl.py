# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The channel's deadlines leave room for the CCHIA passes (ADR-017 item 5): ``hunt close`` waits
for the after-pass, and ``hunt start`` for the before-pass, at every hop."""

from __future__ import annotations

import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller import ctl, operator
from bladerunner.controller.settings import MAX_AFTER_DEADLINE_S, MAX_BEFORE_DEADLINE_S
from bladerunner.controller.wire import DEFAULT_DEADLINE_S
from bladerunner.hunt.assessment import AFTER_PASS_MARGIN_S

SID = "hs-0123456789abcdef"


def _deadline_of(monkeypatch: pytest.MonkeyPatch, *argv: str) -> float:
    seen: list[float] = []

    def fake_call(conn: object, kind: str, args: object, *, deadline_s: float) -> object:
        seen.append(deadline_s)
        return {"state": "closed"}

    monkeypatch.setattr(ctl, "call", fake_call)
    ends = socket.socketpair()
    try:
        assert ctl.main(list(argv), connect=lambda: ends[0]) == 0
    finally:
        ends[1].close()
    (deadline,) = seen
    return deadline


def test_hunt_close_waits_for_the_after_pass_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    close = _deadline_of(monkeypatch, "hunt", "close", SID, "--actor", "alice")
    assert close == ctl.CLOSE_DEADLINE_S
    # The engine's close: its wait for the observations in progress, the after-pass, then the
    # seal and the sweep's revoke (fix round 2, R-I1).
    from bladerunner.hunt.assessment import CLOSE_WAIT_S

    assert operator.CLOSE_DEADLINE_S >= CLOSE_WAIT_S + MAX_AFTER_DEADLINE_S + 10
    assert operator.CLOSE_DEADLINE_S == 135.0  # ADR-017, amendment 1, point 6: unchanged
    # The controller's relay, then the sensor's stop and the ingest's close.
    assert ctl.CLOSE_DEADLINE_S >= operator.CLOSE_DEADLINE_S + 2 * DEFAULT_DEADLINE_S
    # An abort still waits for nobody's after-pass.
    abort = _deadline_of(monkeypatch, "hunt", "abort", SID, "--actor", "alice")
    assert abort == ctl.DEADLINE_S


def test_the_after_pass_margin_leaves_room_for_the_seal() -> None:
    assert 0 < AFTER_PASS_MARGIN_S < MAX_AFTER_DEADLINE_S


def test_a_pass_holds_its_cleanups_within_its_own_deadline() -> None:
    """ADR-017, amendment 1, point 6: the container's cleanup and the engine's discard come out of
    the run's deadline, so a pass never takes more than what the relays above count for it."""
    from bladerunner.cchia import DISCARD_S
    from bladerunner.cchia.remote import MIN_RUN_S, run_budget
    from bladerunner.cchia.runner import CLEANUP_S
    from bladerunner.controller.settings import MIN_PASS_DEADLINE_S

    for deadline in (MIN_PASS_DEADLINE_S, MAX_BEFORE_DEADLINE_S, MAX_AFTER_DEADLINE_S):
        assert run_budget(deadline) >= MIN_RUN_S
        assert run_budget(deadline) + CLEANUP_S + DISCARD_S <= deadline


def test_hunt_start_still_covers_the_before_pass() -> None:
    from bladerunner.k8s.client import DEFAULT_TIMEOUT_S
    from bladerunner.k8s.ephemeral import ATTACH_WAIT_S

    assert MAX_BEFORE_DEADLINE_S <= 20  # ADR-017 item 4: synchronous and short
    assert operator.OPEN_DEADLINE_S >= DEFAULT_DEADLINE_S + MAX_BEFORE_DEADLINE_S
    worst = (
        operator.OPEN_LOCK_WAIT_S
        + DEFAULT_DEADLINE_S  # the engine's status
        + operator.MAX_LOST_PER_OPEN * 2 * DEFAULT_DEADLINE_S
        + operator.OPEN_DEADLINE_S  # the open, with its before-pass
        + 2 * DEFAULT_DEADLINE_S  # sensors ready, and a roll back's abort
        + 2 * DEFAULT_TIMEOUT_S
        + ATTACH_WAIT_S
        + 2 * DEFAULT_TIMEOUT_S
    )
    # The before-pass waits for its token and its turn within its own deadline, which the open's
    # relay already counts (test_the_worst_before_pass_ends_within_its_deadline).
    assert worst == 140.0
    assert ctl.START_DEADLINE_S >= worst + 2 * DEFAULT_DEADLINE_S


class _Engine:
    def __init__(self, name: str, calls: list[tuple[str, str]]) -> None:
        self.name, self.calls = name, calls

    def __call__(self, kind: str, args: Mapping[str, object]) -> object:
        self.calls.append((self.name, kind))
        if kind == "status":
            return {"sessions": []}
        if kind == "session.open":
            return {"session_id": SID}
        return {"state": "closed"}


def test_the_controller_relays_open_and_close_with_their_own_deadlines() -> None:
    from bladerunner.controller.ingest import SensorIngest
    from tests.test_controller_ingest import FakeWorker

    calls: list[tuple[str, str]] = []
    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    handlers, _ = operator.operator_service(
        _Engine("plain", calls),
        _Engine("signed", calls),
        ingest,
        open_send=_Engine("open", calls),
        close_send=_Engine("close", calls),
    )
    handlers["session.open"]({"namespace": "agents"})
    handlers["session.close"]({"session_id": SID, "actor": "alice"})
    ingest.close(SID)
    handlers["session.abort"]({"session_id": SID, "actor": "alice"})
    assert ("open", "session.open") in calls
    assert ("close", "session.close") in calls
    assert ("plain", "session.abort") in calls
    assert not [c for c in calls if c[0] == "plain" and c[1] in ("session.open", "session.close")]


def test_the_controller_process_builds_the_long_relays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.controller import controller_process
    from tests.k8s_fakes import SpyClient
    from tests.test_controller_processes import _controller_settings

    deadlines: list[float] = []
    real = controller_process.engine_caller

    def spy(connect: Any, deadline_s: float = DEFAULT_DEADLINE_S) -> Any:
        deadlines.append(deadline_s)
        return real(connect, deadline_s)

    monkeypatch.setattr(controller_process, "engine_caller", spy)
    controller_process.build_controller(
        _controller_settings(tmp_path), env={}, client_factory=lambda env: SpyClient()
    )
    assert operator.CLOSE_DEADLINE_S in deadlines
    assert operator.OPEN_DEADLINE_S in deadlines


def test_a_socket_server_bounds_the_request_and_not_its_handler() -> None:
    """``ControlServer``'s timeout covers reading a request; a close that runs an after-pass
    longer than it is still answered (ADR-017 item 5: no change to the servers)."""
    import threading
    import time

    from bladerunner.controller.server import ControlServer
    from bladerunner.controller.wire import call

    def slow(args: Mapping[str, object]) -> object:
        time.sleep(0.6)
        return {"state": "closed"}

    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"session.close": slow}, authorize=lambda conn: True, timeout_s=0.2
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = listener.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            assert call(conn, "session.close", {}, deadline_s=5) == {"state": "closed"}
    finally:
        server.close()
        thread.join(5)


def test_the_controller_relays_session_busy_and_ctl_says_why(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bladerunner.controller.ingest import SensorIngest
    from bladerunner.controller.wire import RequestRefused
    from tests.test_controller_ingest import FakeWorker

    def busy(kind: str, args: Mapping[str, object]) -> object:
        raise RequestRefused("session_busy")

    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    handlers, _ = operator.operator_service(busy, busy, ingest, open_send=busy, close_send=busy)
    for kind, args in (
        ("session.close", {"session_id": SID, "actor": "alice"}),
        ("session.extension_request", {"session_id": SID, "actor": "alice", "extra_s": 60}),
    ):
        with pytest.raises(RequestRefused) as refused:
            handlers[kind](args)
        assert refused.value.code == "session_busy", kind

    def refusing_call(conn: object, kind: str, args: object, *, deadline_s: float) -> object:
        raise RequestRefused("session_busy")

    monkeypatch.setattr(ctl, "call", refusing_call)
    ends = socket.socketpair()
    try:
        assert ctl.main(["hunt", "close", SID, "--actor", "alice"], connect=lambda: ends[0]) == 1
    finally:
        ends[1].close()
    err = capsys.readouterr().err
    assert "refused: session_busy" in err
    assert "CCHIA" in err and "abort" in err  # what it means, and what still works


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        ({"proposal": None, "runs_at_once": False}, "no proposal is open"),
        (
            {
                "runs_at_once": True,
                "proposal": {
                    "proposal_id": "pr-1", "action": "suspend", "rung": 1,
                    "corroborations": [{"detector": "cred_out_of_pattern", "verdict": "detected"}],
                },
            },
            "promoting runs pr-1 at once: suspend (rung 1), for cred_out_of_pattern",
        ),
        (
            {
                "runs_at_once": False,
                "proposal": {
                    "proposal_id": "pr-2", "action": "terminate", "rung": 4, "corroborations": [],
                },
            },
            "pr-2 is open and needs its own signature: terminate (rung 4)",
        ),
    ],
)  # fmt: skip
def test_hunt_promote_says_what_it_would_run_apart_from_the_bytes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: dict[str, object],
    says: str,
) -> None:
    monkeypatch.setattr(ctl, "call", lambda *a, **k: {"request": "{the bytes}", **answer})
    ends = socket.socketpair()
    try:
        argv = ["hunt", "promote", SID, "--actor", "carol", "--request"]
        assert ctl.main(argv, connect=lambda: ends[0]) == 0
    finally:
        ends[1].close()
    said = capsys.readouterr()
    assert said.out == "{the bytes}"
    assert says in said.err


def test_hunt_release_prints_the_bytes_to_sign_and_reads_them_signed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """As ``hunt promote`` (ADR-016 item 9): the signature is made elsewhere."""
    import io

    seen: list[tuple[str, object, float]] = []

    def fake_call(conn: object, kind: str, args: object, *, deadline_s: float) -> object:
        seen.append((kind, args, deadline_s))
        return {"request": "{the bytes}", "release_id": "rl-1"}

    monkeypatch.setattr(ctl, "call", fake_call)
    base = ["hunt", "release", SID, "--actor", "carol"]
    signature = "-----BEGIN SSH SIGNATURE-----\nx\n"
    for how, stdin in (("--request", b""), ("--signed", f"{{}}\n{signature}".encode())):
        ends = socket.socketpair()
        try:
            assert ctl.main([*base, how], connect=lambda e=ends: e[0], stdin=io.BytesIO(stdin)) == 0
        finally:
            ends[1].close()
        if how == "--request":
            assert capsys.readouterr().out == "{the bytes}"
    who = {"session_id": SID, "actor": "carol"}
    assert seen == [
        ("session.release_request", who, ctl.DEADLINE_S),
        (
            "session.release",
            {**who, "request": "{}\n", "signatures": [signature]},
            ctl.SIGNED_DEADLINE_S,
        ),
    ]
    for wrong in (base, [*base, "--request", "--signed"]):
        with pytest.raises(SystemExit):
            ctl.main(wrong)


@pytest.mark.parametrize(
    "argv",
    [
        ["proposals", "show", SID, "pr-2", "--actor", "carol", "--request"],
        ["hunt", "release", SID, "--actor", "carol", "--request"],
        ["hunt", "promote", SID, "--actor", "carol", "--request"],
    ],
)
def test_who_asks_for_the_bytes_to_sign_is_told_what_was_lost(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """``--request`` prints only the bytes: the loss goes apart from them, escaped."""
    entry = {"decision_id": "dc-1", "rung": 1, "action": "suspend", "status": "lost"}
    answer = {
        "request": "{the bytes}",
        "containment": [{**entry, "lost": ["isolation_policy_missing", "x\n\x1b[2J"]}],
        "notice": {"about": "containment_lost", "todo": ["look_at_the_pod"]},
    }
    monkeypatch.setattr(ctl, "call", lambda *a, **k: answer)
    ends = socket.socketpair()
    try:
        assert ctl.main(argv, connect=lambda: ends[0]) == 0
    finally:
        ends[1].close()
    said = capsys.readouterr()
    assert said.out == "{the bytes}"
    assert "isolation_policy_missing" in said.err and "look_at_the_pod" in said.err
    assert "\x1b" not in said.err and "x\n" not in said.err


def test_who_signs_with_nothing_to_tell_reads_nothing_more(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    answer = {"request": "{the bytes}", "containment": [], "notice": None}
    monkeypatch.setattr(ctl, "call", lambda *a, **k: answer)
    ends = socket.socketpair()
    try:
        argv = ["proposals", "show", SID, "pr-2", "--actor", "carol", "--request"]
        assert ctl.main(argv, connect=lambda: ends[0]) == 0
    finally:
        ends[1].close()
    assert capsys.readouterr().err == ""
