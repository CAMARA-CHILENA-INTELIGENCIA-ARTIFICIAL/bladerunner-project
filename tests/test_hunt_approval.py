# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How a hunt session settles an approval: one check under its lock, the nonce, the evidence.

The session knows nothing of signatures: it receives a check and runs it with what it knows.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from pathlib import Path

import pytest

from bladerunner.hunt import evidence
from bladerunner.hunt import session as session_module
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import (
    NONCE_REUSED,
    ApprovalContext,
    EvidenceError,
    HuntSession,
    TransitionRejected,
)
from tests.hunt_fakes import TEST_POLICY
from tests.test_hunt_checkpoint import SCOPE, START, TTL, Hunt

NONCE = "ab" * 16
SUMMARY = {"payload_sha256": "c" * 64, "signed_head": {"seq": 4, "sha256": "d" * 64}}


class Nonces:
    def __init__(self, answer: bool = True, error: Exception | None = None) -> None:
        self.answer = answer
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def consume(self, session_id: str, nonce: str) -> bool:
        self.calls.append((session_id, nonce))
        if self.error is not None:
            raise self.error
        return self.answer


def in_proposal() -> Hunt:
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    return hunt


def test_the_context_is_what_the_session_knows_now() -> None:
    hunt = in_proposal()
    plain = hunt.checkpoint()
    named = hunt.checkpoint("pr-1")
    seen: list[ApprovalContext] = []

    def check(context: ApprovalContext) -> str | None:
        seen.append(context)
        return None

    assert hunt.session.inspect_approval(check) is None
    [context] = seen
    session = hunt.session
    assert context.info == session.info
    assert context.state is State.PROPOSAL
    assert context.proposal == session.current_proposal
    assert context.transitions == 3
    assert context.checkpoints == ((plain.seq, None), (named.seq, "pr-1"))
    assert context.stored == named.seq
    assert context.pending_accepted == ()
    assert context.expires_at == session.expires_at
    assert context.deadline == 1000.25 + TTL.total_seconds()
    assert context.overdue is False
    assert (context.now_wall, context.now_mono) == (START, 1000.25)
    assert context.recorder is hunt.recorder


def test_inspecting_writes_nothing_and_returns_the_reason() -> None:
    hunt = in_proposal()
    before = list(hunt.recorder.events)
    assert hunt.session.inspect_approval(lambda context: "wrong_rung") == "wrong_rung"
    assert hunt.recorder.events == before


def test_an_accepted_approval_consumes_the_nonce_then_is_written() -> None:
    hunt = in_proposal()
    hunt.checkpoint("pr-1")
    nonces = Nonces()
    order: list[str] = []
    hunt.recorder.on_write = lambda operation: order.append("write")

    def check(context: ApprovalContext) -> None:
        order.append("check")

    def consume(session_id: str, nonce: str) -> bool:
        order.append("consume")
        return Nonces.consume(nonces, session_id, nonce)

    nonces.consume = consume  # type: ignore[method-assign]
    settled = hunt.session.settle_approval(check, nonce=NONCE, nonces=nonces, summary=SUMMARY)
    assert settled is True
    assert order == ["check", "consume", "write"]
    assert nonces.calls == [(hunt.session.info.session_id, NONCE)]
    source, type, payload = hunt.recorder.events[-1]
    seq = len(hunt.recorder.events) - 1
    assert (source, type) == ("session", "approval_accepted")
    assert payload == {
        **SUMMARY,
        "current_head": {"seq": seq, "sha256": hunt.recorder._hash(seq)},
    }


def test_a_failed_check_is_written_without_touching_the_nonce() -> None:
    hunt = in_proposal()
    nonces = Nonces()
    summary = {**SUMMARY, "reason": "forged"}
    settled = hunt.session.settle_approval(
        lambda context: "wrong_action", nonce=NONCE, nonces=nonces, summary=summary
    )
    assert settled is False
    assert nonces.calls == []
    assert hunt.recorder.events[-1] == (
        "session",
        "approval_rejected",
        {**SUMMARY, "reason": "wrong_action"},
    )


@pytest.mark.parametrize("nonces", [Nonces(answer=False), Nonces(error=OSError("disk"))])
def test_a_spent_or_unusable_nonce_is_a_rejection(
    nonces: Nonces, caplog: pytest.LogCaptureFixture
) -> None:
    hunt = in_proposal()
    with caplog.at_level(logging.ERROR):
        settled = hunt.session.settle_approval(
            lambda context: None, nonce=NONCE, nonces=nonces, summary=SUMMARY
        )
    assert settled is False
    assert hunt.recorder.events[-1][1:] == (
        "approval_rejected",
        {**SUMMARY, "reason": NONCE_REUSED},
    )
    assert (nonces.error is not None) == ("OSError" in caplog.text)


def test_a_closed_session_writes_nothing_and_logs_a_fixed_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    hunt = in_proposal()
    hunt.session.apply(Event.ABORT, actor="alice")
    before = list(hunt.recorder.events)
    nonces = Nonces()
    with caplog.at_level(logging.WARNING):
        settled = hunt.session.settle_approval(
            lambda context: None, nonce=NONCE, nonces=nonces, summary=SUMMARY
        )
    assert settled is False
    assert nonces.calls == []
    assert hunt.recorder.events == before
    assert "approval rejected once closed" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        hunt.session.settle_approval(
            lambda context: "x" * 500, nonce=NONCE, nonces=nonces, summary=SUMMARY
        )
    assert "xxxx" not in caplog.text


def test_a_check_that_raises_writes_and_consumes_nothing() -> None:
    hunt = in_proposal()
    before = list(hunt.recorder.events)
    nonces = Nonces()

    def check(context: ApprovalContext) -> None:
        raise RuntimeError("bug")

    with pytest.raises(RuntimeError):
        hunt.session.settle_approval(check, nonce=NONCE, nonces=nonces, summary=SUMMARY)
    assert hunt.recorder.events == before
    assert nonces.calls == []
    assert hunt.session.state is State.PROPOSAL


def test_an_acceptance_that_cannot_be_written_keeps_the_nonce_spent() -> None:
    hunt = in_proposal()
    nonces = Nonces()

    def check(context: ApprovalContext) -> None:
        hunt.recorder.fail = True

    with pytest.raises(EvidenceError):
        hunt.session.settle_approval(check, nonce=NONCE, nonces=nonces, summary=SUMMARY)
    assert nonces.calls == [(hunt.session.info.session_id, NONCE)]
    assert hunt.session.state is State.CLOSED


def test_settling_inside_another_operation_is_refused() -> None:
    hunt = in_proposal()
    errors: list[Exception] = []

    def nested(operation: str) -> None:
        try:
            hunt.session.settle_approval(
                lambda context: None, nonce=NONCE, nonces=Nonces(), summary=SUMMARY
            )
        except TransitionRejected as exc:
            errors.append(exc)

    hunt.recorder.on_write = nested
    hunt.checkpoint()
    assert len(errors) == 1


def test_an_observation_being_stored_is_pending_with_where_it_was_accepted() -> None:
    hunt = in_proposal()
    started, release = threading.Event(), threading.Event()

    def slow() -> None:
        started.set()
        release.wait()

    hunt.recorder.on_redact = slow
    observer = threading.Thread(target=hunt.session.record, args=("ebpf", "exec", {}))
    observer.start()
    try:
        assert started.wait(10)
        seen: list[ApprovalContext] = []
        hunt.session.inspect_approval(lambda context: seen.append(context))  # type: ignore[func-returns-value]
        assert seen[0].pending_accepted == (len(hunt.recorder.events) + 1,)
    finally:
        release.set()
        observer.join()


def test_a_due_session_is_not_closed_by_the_check_but_by_its_next_use() -> None:
    hunt = in_proposal()
    hunt.clock.advance(TTL)
    seen: list[ApprovalContext] = []
    hunt.session.settle_approval(
        lambda context: seen.append(context) or "session_expired",  # type: ignore[func-returns-value]
        nonce=NONCE,
        nonces=Nonces(),
        summary=SUMMARY,
    )
    assert seen[0].state is State.PROPOSAL
    assert hunt.recorder.events[-1][1] == "approval_rejected"
    assert hunt.session.state is State.CLOSED


# --- Reading one event of the evidence ---------------------------------------------------


def test_an_event_is_read_with_the_hash_of_its_bytes(tmp_path: Path) -> None:
    from bladerunner.hunt.clock import ManualClock

    clock = ManualClock(START, 5.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: evidence.EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        policy=TEST_POLICY,
    )
    folder = tmp_path / session.info.session_id
    session.apply(Event.PREPARE, actor="alice")
    store = session._recorder
    for seq, name in ((0, "session.json"), (1, "events/000001.json")):
        data = (folder / name).read_bytes()
        digest, content = store.read_event(seq)
        assert digest == hashlib.sha256(data).hexdigest()
        assert content == json.loads(data)
    with pytest.raises(OSError):
        store.read_event(2)
    for wrong in (-1, True, "1"):
        with pytest.raises(ValueError):
            evidence.read_event(folder, wrong)  # type: ignore[arg-type]


def test_the_fake_recorder_reads_its_events() -> None:
    hunt = in_proposal()
    seq = len(hunt.recorder.events)
    digest, content = hunt.recorder.read_event(seq)
    assert digest == hunt.recorder._hash(seq)
    assert (content["seq"], content["source"], content["type"]) == (seq, "session", "transition")
    with pytest.raises(FileNotFoundError):
        hunt.recorder.read_event(seq + 1)


# --- Hostile requests: the evidence they cost is capped ---------------------------------


def _reject(hunt: Hunt, reason: str = "bad_signature") -> bool:
    return hunt.session.settle_approval(
        lambda context: reason, nonce=NONCE, nonces=Nonces(), summary=SUMMARY
    )


def _written(hunt: Hunt, type: str) -> list[dict[str, object]]:
    return [
        payload
        for source, kind, payload in hunt.recorder.events
        if (source, kind) == ("session", type)
    ]


def test_the_caps_on_recorded_rejections() -> None:
    assert session_module.MAX_REJECTIONS_PER_PROPOSAL == 16
    assert session_module.MAX_REJECTIONS_PER_SESSION == 256


def test_rejections_past_the_proposal_cap_are_counted_not_written() -> None:
    hunt = in_proposal()
    cap = session_module.MAX_REJECTIONS_PER_PROPOSAL
    for _ in range(cap + 3):
        assert _reject(hunt) is False
    assert len(_written(hunt, "approval_rejected")) == cap
    assert _written(hunt, "approval_rejections_suppressed") == [
        {
            "suppressed": 1,
            "recorded": cap,
            "max_per_proposal": cap,
            "max_per_session": session_module.MAX_REJECTIONS_PER_SESSION,
            "final": False,
        }
    ]
    assert hunt.session.state is State.PROPOSAL


def test_a_new_proposal_has_its_own_cap_within_the_session_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_module, "MAX_REJECTIONS_PER_PROPOSAL", 2)
    monkeypatch.setattr(session_module, "MAX_REJECTIONS_PER_SESSION", 3)
    hunt = in_proposal()
    for _ in range(3):
        _reject(hunt)
    assert len(_written(hunt, "approval_rejected")) == 2
    hunt.session.apply(Event.REJECT, actor="alice")
    hunt.open()
    for _ in range(3):
        _reject(hunt)
    assert len(_written(hunt, "approval_rejected")) == 3  # the session cap
    [notice] = _written(hunt, "approval_rejections_suppressed")
    assert notice["suppressed"] == 1  # only the first one is announced


def test_rejections_without_a_proposal_share_one_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MAX_REJECTIONS_PER_PROPOSAL", 2)
    hunt = Hunt(State.OBSERVING)
    for _ in range(4):
        _reject(hunt)
    assert len(_written(hunt, "approval_rejected")) == 2


def test_the_final_count_is_written_before_the_seal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MAX_REJECTIONS_PER_PROPOSAL", 1)
    hunt = in_proposal()
    for _ in range(4):
        _reject(hunt)
    hunt.session.apply(Event.ABORT, actor="alice")
    *_, (source, last, payload), (_, closing, _) = hunt.recorder.events
    assert (source, last, closing) == ("session", "approval_rejections_suppressed", "transition")
    assert payload["suppressed"] == 3 and payload["recorded"] == 1 and payload["final"] is True


def test_no_suppression_writes_no_final_count() -> None:
    hunt = in_proposal()
    _reject(hunt)
    hunt.session.apply(Event.ABORT, actor="alice")
    assert _written(hunt, "approval_rejections_suppressed") == []


def test_an_accepted_approval_is_never_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MAX_REJECTIONS_PER_PROPOSAL", 1)
    hunt = in_proposal()
    for _ in range(3):
        _reject(hunt)
    settled = hunt.session.settle_approval(
        lambda context: None, nonce=NONCE, nonces=Nonces(), summary=SUMMARY
    )
    assert settled is True
    assert len(_written(hunt, "approval_accepted")) == 1
