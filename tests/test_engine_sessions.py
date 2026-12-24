# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Sessions live in the engine container, each with a policy engine wired to the process's
``CancelSender`` and remote resolver (ADR-014 as amended on 2026-12-10).

An abort cancels the decision's token and the sender posts the signed ``cancel``; the abort
never waits for the post, even when the actuator does not answer.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.sessions import EngineParts, EngineSessions, engine_handlers
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import Mode
from bladerunner.log_lines import LINES
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.doubles import FakeContainmentChecker
from bladerunner.policy.engine import CancelSender, EngineError, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.models import Proposal
from bladerunner.policy.remote import RemoteActuator
from tests.hunt_fakes import TEST_PROMOTION, accept_promotion
from tests.test_policy_abort_cancel import K_ACT
from tests.test_policy_engine import ACTION_OF, POLICY, TARGET, UID, MemoryNonces
from tests.test_policy_grants import with_scope

K_GRANT = OrderKey(b"g" * 32)
FINGERPRINT = "secret:hmac-sha256:" + "0" * 16


def controller_event(source: str = "netflow", payload: object = None) -> dict[str, object]:
    """What the controller sends: the normalizer's event (redaction leaves this one alone)."""
    body = {"bytes_out": 10_000_000} if payload is None else payload
    return normalize(source, "observation", body, fingerprint=lambda text: FINGERPRINT).event


def make_factory(url: str, *, actuator_timeout_s: float = 1.0, wire_sender: bool = True) -> Any:
    def make(parts: EngineParts) -> PolicyEngine:
        verifier = ApprovalVerifier(
            parts.policy.signers_path,
            parts.policy.signers,
            parts.policy.signer_roles,
            MemoryNonces(),
            parts.resolver,
            max_validity=parts.policy.approval_validity,
            two_person_rungs=parts.policy.two_person_rungs,
        )
        actuators = [
            RemoteActuator(action, rung, url, timeout_s=actuator_timeout_s)
            for rung, actions in parts.policy.rung_actions.items()
            for action in actions
        ]
        return PolicyEngine(
            parts.policy,
            actuators,
            verifier,
            FakeContainmentChecker(),
            parts.clock,
            order_key=K_ACT,
            cancel_sender=parts.cancel_sender if wire_sender else None,
            grant_sender=parts.grant_sender,
        )

    return make


@pytest.fixture
def silent_actuator() -> Iterator[str]:
    """An actuator address that accepts connections and never answers."""
    listener = socket.create_server(("127.0.0.1", 0))
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        listener.close()


_STARTED: list[GrantSender] = []


@pytest.fixture(autouse=True)
def _close_grant_senders() -> Iterator[None]:
    """No sender thread outlives its test (a thread left running breaks the tests that trace
    every bytecode)."""
    yield
    while _STARTED:
        _STARTED.pop().close()


def _granting_sender() -> GrantSender:
    """A grant sender whose granter grants everything: these tests are about the actuator."""
    sender = GrantSender(
        K_GRANT, "http://granter:8080", post=lambda url, e, t: with_scope(e, (True, "granted"))
    )
    sender.start()
    _STARTED.append(sender)
    return sender


def _sessions(
    tmp_path: Path, url: str, *, assessor: Any = None, **options: Any
) -> tuple[EngineSessions, CancelSender]:
    sender = CancelSender(K_ACT, url, timeout_s=0.3, poll_s=0.01)
    resolver = StaticTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
    sessions = EngineSessions(
        policy=POLICY,
        evidence_root=tmp_path / "evidence",
        cluster="local",
        resolver=resolver,
        cancel_sender=sender,
        grant_sender=_granting_sender(),
        engine_factory=make_factory(url, **options),
        promotion_verifiers=lambda session: accept_promotion,
        assessor=assessor,
    )
    return sessions, sender


def _open(sessions: EngineSessions, mode: Mode = Mode.ENFORCE) -> str:
    """Open a session (always observe) and, for ``enforce``, promote it (ADR-015)."""
    session = sessions.open(
        namespace="agents",
        kind="Pod",
        name="suspect-0",
        ttl=timedelta(minutes=30),
        opened_by="alice",
    )
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    session_id = session.info.session_id
    if mode is Mode.ENFORCE:
        sessions.promote(session_id, actor="alice", approval=TEST_PROMOTION)
        assert session.mode is Mode.ENFORCE
    return session_id


def test_every_engine_session_opens_in_observe(tmp_path: Path, silent_actuator: str) -> None:
    import inspect

    assert "mode" not in inspect.signature(EngineSessions.open).parameters
    sessions, _ = _sessions(tmp_path, silent_actuator)
    session_id = _open(sessions, Mode.OBSERVE)
    session = sessions.session(session_id)
    assert session is not None
    assert (session.info.mode, session.mode) == (Mode.OBSERVE, Mode.OBSERVE)


def test_every_session_engine_has_the_process_sender_and_resolver(
    tmp_path: Path, silent_actuator: str
) -> None:
    sessions, sender = _sessions(tmp_path, silent_actuator)
    # One contain grant per namespace (ADR-016 item 3): the second session stays in observe.
    first, second = _open(sessions), _open(sessions, Mode.OBSERVE)
    engines = [sessions.engine(first), sessions.engine(second)]
    assert engines[0] is not engines[1]
    for engine in engines:
        assert engine is not None
        assert engine._cancel_sender is sender
        assert engine._verifier.resolver is sessions.resolver


def test_an_engine_without_the_sender_is_refused(tmp_path: Path, silent_actuator: str) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator, wire_sender=False)
    with pytest.raises(EngineError):
        _open(sessions)
    assert sessions.summary() == []


def test_the_abort_does_not_wait_for_a_silent_actuator(
    tmp_path: Path, silent_actuator: str
) -> None:
    sessions, sender = _sessions(tmp_path, silent_actuator)
    sender.start()
    try:
        session_id = _open(sessions)
        citation = sessions.record(session_id, "netflow", "observation", controller_event())
        engine = sessions.engine(session_id)
        assert engine is not None
        proposal = Proposal(
            action=ACTION_OF[1],
            rung=1,
            target=TARGET,
            evidence_refs=(citation,),
            skip_from_rung=None,
            justification_sha256=None,
            corroborations=(),
            skip_justification=None,
        )
        decision = engine.decide(engine.propose(proposal).proposal_id)
        worker = threading.Thread(target=lambda: _swallow(lambda: engine.execute(decision)))
        worker.start()
        deadline = time.monotonic() + 5
        while not sender._watched and time.monotonic() < deadline:
            time.sleep(0.005)
        assert sender._watched, "the order was never watched"
        started = time.monotonic()
        state = sessions.abort(session_id, "bob")
        elapsed = time.monotonic() - started
        assert state is State.CLOSED
        assert elapsed < 0.1
        deadline = time.monotonic() + 5
        while not sender.outcomes() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sender.outcomes() == [(decision.decision_id, "send_failed")]
        worker.join(5)
    finally:
        sender.close()


def _swallow(call: Any) -> None:
    try:
        call()
    except Exception:  # noqa: BLE001, S110 - only the abort's timing counts here
        pass


def _stored(tmp_path: Path, session_id: str, citation: str) -> dict[str, Any]:
    data = (tmp_path / "evidence" / session_id / f"{citation}.json").read_text("utf-8")
    return dict(json.loads(data))


def test_the_engine_stores_the_controller_event_as_it_came(
    tmp_path: Path, silent_actuator: str
) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    session_id = _open(sessions, Mode.OBSERVE)
    event = controller_event()
    citation = sessions.record(session_id, "netflow", "observation", event)
    assert _stored(tmp_path, session_id, citation)["payload"] == event


@pytest.mark.parametrize(
    "event",
    [
        {"v": 1, "source": "other", "type": "observation", "fields": {}, "signals": []},
        {"v": 2, "source": "netflow", "type": "observation", "fields": {}, "signals": []},
        {"raw": "not what the controller makes"},
    ],
)
def test_an_event_the_controller_did_not_make_is_not_stored(
    tmp_path: Path, silent_actuator: str, event: dict[str, object]
) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    session_id = _open(sessions, Mode.OBSERVE)
    citation = sessions.record(session_id, "netflow", "observation", event)
    stored = _stored(tmp_path, session_id, citation)["payload"]
    assert stored["fields"] == {}
    assert stored["limits_hit"] == ["not_normalized_by_the_controller"]


def _stamped(observed_at: object) -> dict[str, object]:
    event = normalize(
        "netflow",
        "observation",
        {"bytes_out": 1},
        fingerprint=lambda text: FINGERPRINT,
        observed_at="2026-12-11T10:00:00Z",
    ).event
    if observed_at is not _KEEP:
        event["observed_at"] = observed_at
    return event


_KEEP = object()
_STAMP = {
    "untrusted": True,
    "quoted": "2026-12-11T10:00:00Z",
    "truncated": False,
    "length": 20,
    "fingerprint": FINGERPRINT,
}


def test_the_engine_keeps_the_normalizers_observed_at(tmp_path: Path, silent_actuator: str) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    session_id = _open(sessions, Mode.OBSERVE)
    event = _stamped(_KEEP)
    citation = sessions.record(session_id, "netflow", "observation", event)
    stored = _stored(tmp_path, session_id, citation)["payload"]
    assert stored["observed_at"] == event["observed_at"]
    assert stored["limits_hit"] == []


@pytest.mark.parametrize(
    "observed_at",
    [
        5,
        "2026-12-11T10:00:00Z",
        None,
        [],
        {},
        {**_STAMP, "untrusted": False},
        {**_STAMP, "quoted": 7},
        {**_STAMP, "truncated": 0},
        {**_STAMP, "length": True},
        {**_STAMP, "length": -1},
        {**_STAMP, "fingerprint": None},
        {**_STAMP, "extra": 1},
        {k: v for k, v in _STAMP.items() if k != "length"},
    ],
)
def test_an_observed_at_not_in_the_normalizers_shape_is_not_stored(
    tmp_path: Path, silent_actuator: str, observed_at: object
) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    session_id = _open(sessions, Mode.OBSERVE)
    citation = sessions.record(session_id, "netflow", "observation", _stamped(observed_at))
    stored = _stored(tmp_path, session_id, citation)["payload"]
    assert "observed_at" not in stored
    assert stored["fields"] == {}
    assert stored["limits_hit"] == ["not_normalized_by_the_controller"]


def test_the_engine_socket_records_and_aborts(tmp_path: Path, silent_actuator: str) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    handlers = engine_handlers(sessions)
    session_id = _open(sessions, Mode.OBSERVE)
    record = handlers["session.record"]
    args = {"session_id": session_id, "source": "netflow", "type": "observation"}
    citation = record({**args, "event": controller_event()})
    assert type(citation) is dict and set(citation) == {"citation"}
    assert re.fullmatch(r"events/[0-9]{6}", citation["citation"])
    for bad, code in [
        ({**args, "session_id": "nope", "event": {}}, "no_session"),
        ({**args, "event": []}, "bad_request"),
        ({"session_id": session_id}, "bad_request"),
        ({**args, "source": "_session", "event": {}}, "bad_request"),
    ]:
        with pytest.raises(RequestRefused) as refused:
            record(bad)
        assert refused.value.code == code
    assert handlers["session.abort"]({"session_id": session_id, "actor": "bob"}) == {
        "state": "closed"
    }
    with pytest.raises(RequestRefused) as refused:
        handlers["session.abort"]({"session_id": session_id, "actor": 3})
    assert refused.value.code == "bad_request"


def test_the_registry_checks_its_limits_and_its_factory(
    tmp_path: Path, silent_actuator: str
) -> None:
    sessions, sender = _sessions(tmp_path, silent_actuator)
    options: dict[str, Any] = {
        "policy": POLICY,
        "evidence_root": tmp_path,
        "cluster": "local",
        "resolver": sessions.resolver,
        "grant_sender": GrantSender(K_GRANT, silent_actuator),
        "engine_factory": make_factory(silent_actuator),
        "promotion_verifiers": lambda session: accept_promotion,
    }
    with pytest.raises(TypeError):
        EngineSessions(cancel_sender=object(), **options)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        EngineSessions(cancel_sender=sender, max_sessions=0, **options)
    one = EngineSessions(cancel_sender=sender, max_sessions=1, **options)
    _open(one)
    with pytest.raises(EngineError):
        _open(one)

    def broken(parts: EngineParts) -> PolicyEngine:
        raise RuntimeError("no engine")

    failing = EngineSessions(cancel_sender=sender, **{**options, "engine_factory": broken})
    with pytest.raises(RuntimeError):
        _open(failing)
    assert failing.summary() == []


def test_unknown_sessions_and_status(tmp_path: Path, silent_actuator: str) -> None:
    sessions, _ = _sessions(tmp_path, silent_actuator)
    handlers = engine_handlers(sessions)
    session_id = _open(sessions, Mode.OBSERVE)
    assert handlers["status"]({}) == {
        "sessions": [{"session_id": session_id, "state": "observing"}],
        "pending_revokes": [],
        "orphans": [],
        "orphans_total": 0,
        "cchia": "off",
        # The process's own count, which other tests of this run may have raised.
        "log_lines_dropped": LINES.dropped,
    }
    for bad in [{"session_id": "nope", "actor": "bob"}, {"session_id": session_id}]:
        with pytest.raises(RequestRefused):
            handlers["session.abort"](bad)
    with pytest.raises(KeyError):
        sessions.abort("nope", "bob")
    assert sessions.engine("nope") is None


def test_the_socket_refusals_and_closed_sessions(
    tmp_path: Path, silent_actuator: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt.session import LimitExceeded

    sessions, _ = _sessions(tmp_path, silent_actuator)
    handlers = engine_handlers(sessions)
    session_id = _open(sessions, Mode.OBSERVE)
    citation = sessions.record(session_id, "netflow", "observation", ["not", "a", "dict"])  # type: ignore[arg-type]
    assert _stored(tmp_path, session_id, citation)["payload"]["limits_hit"] == [
        "not_normalized_by_the_controller"
    ]
    with pytest.raises(RequestRefused) as refused:
        handlers["session.abort"]({"session_id": session_id, "actor": "bad actor!"})
    assert refused.value.code == "bad_request"

    def over(*args: Any) -> str:
        raise LimitExceeded("netflow")

    monkeypatch.setattr(sessions, "record", over)
    args = {"session_id": session_id, "source": "netflow", "type": "observation", "event": {}}
    with pytest.raises(RequestRefused) as refused:
        handlers["session.record"](args)
    assert refused.value.code == "limit_exceeded"
    monkeypatch.undo()
    sessions.abort(session_id, "bob")
    assert sessions.summary() == []  # a closed session is dropped
    assert sessions.engine(session_id) is None


def test_the_engine_refuses_a_resolver_server_of_another_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bladerunner.controller import server
    from bladerunner.engine import engine_process

    closed: list[bool] = []

    class Conn:
        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(server, "unix_client", lambda path, timeout: Conn())
    monkeypatch.setattr(server, "peer_uid", lambda conn: 10001)
    assert isinstance(engine_process.controller_connector(Path("/r.sock"), 10001)(), Conn)
    with pytest.raises(ConnectionRefusedError):
        engine_process.controller_connector(Path("/r.sock"), 10003)()
    assert closed == [True]


# --- TASK-034 (ADR-017 item 4): the before-pass, outside the registry's lock -----------------


def test_the_before_pass_runs_outside_the_registry_lock(
    tmp_path: Path, silent_actuator: str
) -> None:
    armed, started, release = threading.Event(), threading.Event(), threading.Event()
    phases: list[tuple[str, str]] = []

    def slow(phase: str, info: Any, recorder: Any, **limits: Any) -> tuple[str, dict[str, Any]]:
        phases.append((phase, info.session_id))
        if phase == "before" and armed.is_set():
            started.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "slow"}

    sessions, _ = _sessions(tmp_path, silent_actuator, assessor=slow)
    first = _open(sessions, Mode.OBSERVE)
    armed.set()
    opened: list[str] = []
    opener = threading.Thread(target=lambda: opened.append(_open(sessions, Mode.OBSERVE)))
    opener.start()
    try:
        assert started.wait(5)
        # While the second session's before-pass runs, the others are answered at once.
        began = time.monotonic()
        sessions.record(first, "netflow", "observation", controller_event())
        listed = sessions.summary()
        assert time.monotonic() - began < 2
        assert opener.is_alive() and not opened
        assert first in [item["session_id"] for item in listed]
    finally:
        release.set()
        opener.join(10)
    assert opened and [phase for phase, _ in phases] == ["before", "before"]
    second = sessions.session(opened[0])
    assert second is not None and second.state is State.OBSERVING


def test_the_before_pass_runs_after_the_observe_grant_is_asked(
    tmp_path: Path, silent_actuator: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        order.append(phase)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    sessions, _ = _sessions(tmp_path, silent_actuator, assessor=assessor)
    grant = sessions._grants.grant_observe
    monkeypatch.setattr(
        sessions._grants,
        "grant_observe",
        lambda *args, **kwargs: (order.append("grant_observe"), grant(*args, **kwargs))[1],
    )
    _open(sessions, Mode.OBSERVE)
    assert order == ["grant_observe", "before"]


def test_cchia_output_is_charged_to_the_evidence_quota_and_refused_past_it(
    tmp_path: Path,
) -> None:
    from bladerunner.engine.sessions import EvidenceQuota, _ControllerRedacted
    from bladerunner.hunt.evidence import CchiaOutputTooLarge
    from tests.test_hunt_evidence import make_info

    quota = EvidenceQuota(1 << 20)
    store = _ControllerRedacted(tmp_path, make_info(), quota=quota)
    output = store.cchia_output("before")
    output.mkdir()
    (output / "a.bin").write_bytes(b"x" * 100_000)
    used = quota.used
    store.add_cchia("before")
    assert quota.used >= used + 100_000
    output = store.cchia_output("after")
    output.mkdir()
    (output / "b.bin").write_bytes(b"x" * (1 << 20))
    with pytest.raises(CchiaOutputTooLarge):
        store.add_cchia("after")


# --- Fix round 2 (Le-A re-reviews R-I1, R-m1): the sweep waits for the seal; abort is never busy ---


def test_the_sweep_revokes_a_closing_session_only_after_its_after_pass_and_seal(
    tmp_path: Path, silent_actuator: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    started, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            started.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    sessions, _ = _sessions(tmp_path, silent_actuator, assessor=assessor)
    revoked: list[str] = []
    monkeypatch.setattr(sessions._grants, "revoke", revoked.append)
    session_id = _open(sessions, Mode.OBSERVE)
    session = sessions.session(session_id)
    assert session is not None
    gate, reached = threading.Event(), threading.Event()
    redact = session._recorder.redact_observation

    def held(payload: object, stop: Any = None) -> object:
        reached.set()
        gate.wait(10)
        return redact(payload, stop=stop)

    monkeypatch.setattr(session._recorder, "redact_observation", held)
    observer = threading.Thread(
        target=lambda: sessions.record(session_id, "netflow", "observation", controller_event()),
        daemon=True,
    )
    observer.start()
    assert reached.wait(5)
    closer = threading.Thread(target=lambda: session.close(actor="alice"), daemon=True)
    closer.start()
    try:
        time.sleep(0.2)
        sessions.sweep()  # closed for its callers, its pass still to come
        assert revoked == []
        gate.set()
        assert started.wait(5)
        sessions.sweep()  # its pass runs
        assert revoked == []
    finally:
        gate.set()
        release.set()
        observer.join(5)
        closer.join(5)
    assert session.manifest_sha256 is not None
    sessions.sweep()
    assert revoked == [session_id]


def test_an_abort_of_another_session_is_never_busy(tmp_path: Path, silent_actuator: str) -> None:
    """R-m1: a session whose pass begins while the registry reads its state stays listed open."""
    sessions, _ = _sessions(
        tmp_path,
        silent_actuator,
        assessor=lambda *a, **k: ("cchia_unavailable", {"status": "no_evidence", "reason": "x"}),
    )
    first = _open(sessions, Mode.OBSERVE)
    second = _open(sessions, Mode.OBSERVE)
    session = sessions.session(first)
    assert session is not None
    session._lock.acquire()  # a close's thread, between its operation and its pass
    session._closing.append((Event.CLOSE, "alice", ""))
    aborted: list[object] = []

    def abort() -> None:
        try:
            aborted.append(sessions.abort(second, "bob"))
        except Exception as exc:  # noqa: BLE001 - the test inspects it
            aborted.append(exc)

    aborter = threading.Thread(target=abort, daemon=True)
    try:
        aborter.start()
        time.sleep(0.05)
        session._begin_pass("after")
        aborter.join(2)
    finally:
        session._end_pass()
        session._closing.clear()
        session._lock.release()
    assert aborted == [State.CLOSED]
