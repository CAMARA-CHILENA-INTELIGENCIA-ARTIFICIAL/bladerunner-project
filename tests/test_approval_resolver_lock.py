# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The resolver's I/O runs outside the session's lock, and its failures are refusals (TASK-024)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.proposals import TargetRef
from tests.hunt_fakes import verify_approval
from tests.test_policy_engine import Rig, signed_policy, skip_to

BLOCK_S = 2.0
FAST_S = 0.1


class Resolver:
    """Wraps the rig's resolver: blocks while ``armed`` (off the main thread), or raises."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.armed = False
        self.failing = False
        self.entered = threading.Event()
        self.release = threading.Event()
        self.session: Any = None
        self.under_lock = 0  # calls made while this thread held the session's lock

    def __call__(self, target: TargetRef) -> str | None:
        if self.session is not None and self.session._lock._is_owned():
            self.under_lock += 1
        if self.failing:
            raise ConnectionError("the API server is unreachable")
        if self.armed and threading.current_thread() is not threading.main_thread():
            self.entered.set()
            self.release.wait(BLOCK_S)
        return self.inner(target)


def _rig(tmp_path: Path, keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> Any:
    rig: Any = Rig(policy=signed_policy(tmp_path, keys), keys=keys)
    rig.wrapped = Resolver(rig.resolver.current_uid)
    monkeypatch.setattr(rig.resolver, "current_uid", rig.wrapped)
    return rig


def _while_blocked(rig: Any, call: Callable[[], object]) -> float:
    """Run ``call`` in a thread until the resolver blocks in it, then time another operation of
    the session. Returns how long that operation took."""
    rig.wrapped.armed = True
    worker = threading.Thread(target=lambda: _swallow(call))
    worker.start()
    try:
        assert rig.wrapped.entered.wait(5), "the resolver was never called"
        start = time.monotonic()
        rig.session.record("netflow", "observation", {"bytes_out": 1})
        return time.monotonic() - start
    finally:
        rig.wrapped.release.set()
        worker.join(10)


def _swallow(call: Callable[[], object]) -> None:
    try:
        call()
    except Exception:  # noqa: BLE001, S110 - only the timing of the other operation counts
        pass


@pytest.mark.parametrize("path", ["check", "verify"])
def test_a_slow_resolver_does_not_hold_the_session_lock(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    rig = _rig(tmp_path, approval_keys, monkeypatch)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    rig.engine.decide(record.proposal_id, [approval])
    calls: dict[str, Callable[[], object]] = {
        "check": lambda: rig.verifier.check(approval, rig.session),
        "verify": lambda: verify_approval(rig.verifier, approval, rig.session, rig.engine._binding),
    }
    assert _while_blocked(rig, calls[path]) < FAST_S


def test_no_step_calls_the_resolver_under_the_session_lock(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = _rig(tmp_path, approval_keys, monkeypatch)
    rig.wrapped.session = rig.session
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    assert rig.verifier.precheck(approval, rig.session) is None
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert rig.engine.execute(decision, [approval]).ok
    assert rig.wrapped.under_lock == 0


def _outcome(call: Callable[[], object]) -> tuple[str, object]:
    try:
        call()
    except Exception as exc:  # noqa: BLE001 - the test reports what was raised
        return type(exc).__name__, getattr(exc, "reason", None)
    return "returned", None


def test_a_failing_resolver_at_propose_is_a_refusal(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = _rig(tmp_path, approval_keys, monkeypatch)
    rig.wrapped.failing = True
    outcome = _outcome(lambda: rig.engine.propose(rig.proposal()))
    assert outcome == ("DecisionRefused", "target_unresolved")
    assert rig.session.current_proposal is None


def test_a_failing_resolver_at_execute_is_a_refusal_that_spends_nothing(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = _rig(tmp_path, approval_keys, monkeypatch)
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.wrapped.failing = True
    assert _outcome(lambda: rig.engine.execute(decision)) == (
        "DecisionRefused",
        "target_unresolved",
    )
    assert rig.engine._entries[decision.decision_id].used is False
    assert rig.calls() == []
    rig.wrapped.failing = False
    assert rig.engine.execute(decision).ok
