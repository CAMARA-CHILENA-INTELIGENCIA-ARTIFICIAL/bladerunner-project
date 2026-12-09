# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Hostile input costs what the limits allow, not what the agent sends.

Each cap is a ratio against a baseline read in the same run, so that a slower machine or coverage
instrumentation slows both sides alike. Where the design states an absolute cap, the test checks it
too. The cost of computing (the redactor) is measured in CPU time of the thread, so that a pause of the machine does not count. How
long an abort or a seal waits is measured on the wall clock: a blocked thread spends no CPU. No test
sleeps: threads meet on events.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest

from bladerunner.hunt.events.normalizer import Limits, normalize
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.redaction import Redactor
from bladerunner.hunt.session import HuntSession, Mode, Scope, SessionInfo
from tests.hunt_fakes import TEST_POLICY

_KEY = b"timing session key"
LIMITS = Limits()
BASE = 256 * 1024  # characters of the baseline input: one event at its cap
SIZES = [1_000_000, 2_000_000]
# Over the baseline. Work that followed the input would take 4 or 8 times as long.
RATIO = 3.0
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
# Headers are assembled so that no file holds a literal key block.
KEY_HEADER = "-----BEGIN " + "PRIVATE KEY-----"
WAIT = 60.0  # seconds a thread waits for the other before the test fails


def fp(text: str) -> str:
    digest = hmac.new(_KEY, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return f"secret:hmac-sha256:{digest[:16]}"


def best_of(action: Callable[[], object], runs: int = 3) -> float:
    best = float("inf")
    for _ in range(runs):
        began = time.perf_counter()
        action()
        best = min(best, time.perf_counter() - began)
    return best


def cpu_best_of(action: Callable[[], object], runs: int = 3) -> float:
    """Best CPU time of the calling thread. A pause of the machine does not count as work."""
    best = float("inf")
    for _ in range(runs):
        began = time.thread_time()
        action()
        best = min(best, time.thread_time() - began)
    return best


def _nested(size: int) -> object:
    deep: list[object] = ["-u,"]
    for _ in range(size // 64):
        deep = [deep]
    return {"deep": deep}


# Hostile shapes, each built at about ``size`` characters or items.
SHAPES: dict[str, Callable[[int], object]] = {
    "texts": lambda size: {f"k{i}": "-u," * (size // 24) for i in range(8)},
    "one text": lambda size: {"t": "a " * (size // 2)},
    "long list": lambda size: {"l": ["-u,"] * (size // 3)},
    "wide dict": lambda size: {f"k{i}": "x" for i in range(size // 8)},
    "deep": _nested,
    "key lines": lambda size: {"key": [KEY_HEADER + "Z" * size, *(["Z" * 64] * (size // 64))]},
}


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("shape", list(SHAPES))
def test_the_normalizer_costs_the_same_for_one_or_two_million_hostile_characters(
    shape: str, size: int
) -> None:
    build = SHAPES[shape]
    baseline, hostile = build(BASE), build(size)
    base = best_of(lambda: normalize("agent", "stdout", baseline, fingerprint=fp))
    took = best_of(lambda: normalize("agent", "stdout", hostile, fingerprint=fp))
    assert took < max(base, 1e-3) * RATIO


# The units that took longest per character in the redactor (see test_hunt_redaction).
WORST = ["-u,", "-u,\\\\", "password ", "a ", "-u \\ ", "--password\0", "<password>\n ", "a:"]


def _event_of(unit: str) -> dict[str, object]:
    payload = {f"k{i}": unit * (LIMITS.text // len(unit)) for i in range(8)}
    return normalize("agent", "stdout", payload, fingerprint=fp).event


def _check_redaction_cost(unit: str) -> None:
    redactor = Redactor(_KEY)
    plain, worst = _event_of("x" * 64 + "\n"), _event_of(unit)
    assert len(json.dumps(worst)) > LIMITS.event * 0.9
    assert not redactor.redact(worst).refused
    base = cpu_best_of(lambda: redactor.redact(plain))
    took = cpu_best_of(lambda: redactor.redact(worst))
    assert took < 1
    # Over a plain event of the same size: about 4 times for the slowest unit when this was written.
    assert took < max(base, 1e-3) * 12


@pytest.mark.parametrize("unit", WORST)
def test_the_worst_event_of_256_ki_is_redacted_in_under_a_second(unit: str) -> None:
    _check_redaction_cost(unit)


def test_a_pause_of_the_machine_is_not_counted_as_the_cost_of_the_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulated preemption: every reading of the wall clock jumps 1.5 s, as if the process had
    # been descheduled between the start and the end of each measure. The work did not grow.
    real, jumps = time.perf_counter, [0]

    def jumpy() -> float:
        jumps[0] += 1
        return real() + 1.5 * jumps[0]

    monkeypatch.setattr(time, "perf_counter", jumpy)
    _check_redaction_cost("-u,")


class _GatedStore(EvidenceStore):
    """Evidence whose first fingerprint, asked in the middle of normalizing, waits for the test."""

    def __init__(self, root: Path, info: SessionInfo) -> None:
        super().__init__(root, info)
        self.reached = threading.Event()
        self.release = threading.Event()

    def fingerprint(self, text: str) -> str:
        if not self.reached.is_set():
            self.reached.set()
            assert self.release.wait(WAIT)
        return super().fingerprint(text)


def _abort_while_recording(root: Path, payload: object) -> tuple[float, float]:
    """Abort a session while it normalizes ``payload``; the times of the abort and of the seal.

    The seal is timed from the end of the abort to the manifest: the rest of the observation is
    normalized, redacted and stored, and then the abort is written and the evidence sealed.
    """
    stores: list[_GatedStore] = []

    def open_store(info: SessionInfo) -> _GatedStore:
        stores.append(_GatedStore(root, info))
        return stores[0]

    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=open_store,
        mode=Mode.ENFORCE,
        policy=TEST_POLICY,
    )
    store = stores[0]
    failures: list[BaseException] = []

    def record() -> None:
        try:
            session.record("agent", "stdout", payload)  # type: ignore[arg-type]
        except BaseException as exc:  # noqa: BLE001 - reported by the test thread
            failures.append(exc)

    recording = threading.Thread(target=record)
    recording.start()
    try:
        assert store.reached.wait(WAIT)
        began = time.perf_counter()
        assert session.apply(Event.ABORT, actor="ana") is State.CLOSED
        abort = time.perf_counter() - began
    finally:
        store.release.set()
    began = time.perf_counter()
    recording.join(WAIT)
    seal = time.perf_counter() - began
    assert not recording.is_alive()
    assert failures == []
    assert session.state is State.CLOSED
    assert session.manifest_sha256 is not None
    folder = root / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    return abort, seal


def _record_payload(size: int) -> dict[str, object]:
    return {f"k{i}": "-u," * (size // 24) for i in range(8)}


@pytest.mark.parametrize("size", SIZES)
def test_an_abort_during_a_hostile_record_takes_under_a_second_and_the_seal_under_two(
    tmp_path: Path, size: int
) -> None:
    base_abort, base_seal = _abort_while_recording(tmp_path / "base", _record_payload(BASE))
    abort, seal = _abort_while_recording(tmp_path / "hostile", _record_payload(size))
    # Wall clock on purpose: a thread blocked on a lock spends no CPU. The floor of 0.05 keeps a
    # ratio between two near-zero readings from deciding the test, but it is mostly inert: the
    # absolute bounds above (1 s and 2 s) are what carries the guarantee.
    assert abort < 1
    assert seal < 2
    assert abort < max(base_abort, 0.05) * RATIO
    assert seal < max(base_seal, 0.05) * RATIO


def test_the_gated_store_holds_the_observation_until_released(tmp_path: Path) -> None:
    # The abort above lands in the middle of the observation, never after it.
    held: list[_GatedStore] = []

    def open_store(info: SessionInfo) -> _GatedStore:
        held.append(_GatedStore(tmp_path, info))
        return held[0]

    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=open_store,
        mode=Mode.ENFORCE,
        policy=TEST_POLICY,
    )
    store = held[0]
    recording = threading.Thread(target=session.record, args=("agent", "stdout", {"t": "x"}))
    recording.start()
    assert store.reached.wait(WAIT)
    assert recording.is_alive()
    assert session.manifest_sha256 is None
    store.release.set()
    recording.join(WAIT)
    assert not recording.is_alive()
