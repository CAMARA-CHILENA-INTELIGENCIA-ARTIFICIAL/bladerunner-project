# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The redaction worker (C14, ADR-011 stage 2): a long-lived child process with a deadline and a
kill. A hung redaction stores ``[evidence lost: redaction timeout]`` with the fingerprint the
controller computes itself, the worker is started again, and an abort never waits for it."""

from __future__ import annotations

import io
import json
import runpy
import sys
import threading
import time
import warnings
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt import redaction_worker as worker_module
from bladerunner.hunt.events.normalizer import Normalized, normalize
from bladerunner.hunt.evidence import EvidenceStore, read_event
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.redaction import Redacted, Redactor
from bladerunner.hunt.redaction_worker import (
    LOST_CLOSING,
    LOST_FAILED,
    LOST_TIMEOUT,
    RedactionLost,
    RedactionWorker,
    serve,
)
from bladerunner.hunt.session import EvidenceError, HuntSession, Mode, Scope, SessionInfo
from tests.hunt_fakes import TEST_POLICY

KEY = bytes(range(32))
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
HIDDEN_TEXT = "hunter2-very-private"  # a test value, not a credential
LOGIN = "admin:" + HIDDEN_TEXT  # user and password of a test curl command
WAIT = 30.0

# A worker whose redaction hangs on any payload that holds HANG, and exits on one that holds DIE.
HANGING = [
    sys.executable,
    "-I",
    "-c",
    (
        "import os, sys, time\n"
        "from bladerunner.hunt import redaction_worker as w\n"
        "real = w.Redactor.redact\n"
        "def slow(self, payload):\n"
        "    if 'HANG' in repr(payload): time.sleep(120)\n"
        "    if 'DIE' in repr(payload): os._exit(3)\n"
        "    return real(self, payload)\n"
        "w.Redactor.redact = slow\n"
        "raise SystemExit(w.main())\n"
    ),
]


def _event(text: str) -> dict[str, object]:
    store = Redactor(KEY)
    return normalize(
        "exec", "process", {"cmd": text}, fingerprint=lambda t: store._fingerprint(t)
    ).event


@pytest.fixture
def worker() -> Iterator[RedactionWorker]:
    started = RedactionWorker(deadline_s=1.0, argv=HANGING)
    try:
        yield started
    finally:
        started.close()


# --- the worker itself ----------------------------------------------------------------------


def test_the_worker_redacts_as_the_in_process_redactor_does() -> None:
    real = RedactionWorker()
    try:
        event = _event(f"curl -u {LOGIN} https://x")
        got = real.redact(KEY, event)
    finally:
        real.close()
    assert got == Redactor(KEY).redact(event)
    assert HIDDEN_TEXT not in json.dumps(got.content)


def test_a_request_may_carry_its_own_size_limit_and_deadline() -> None:
    """CCHIA's files (ADR-017): the limit of an event does not change, and only the request that
    names another one has it."""
    payload = ["password=hunter2 " + "x" * 1000] * 400  # over the 256 KiB of an event
    worker = RedactionWorker()
    try:
        assert worker.redact(b"k" * 32, payload).refused
        found = worker.redact(b"k" * 32, payload, max_size=2**20, deadline_s=30)
        assert not found.refused and "hunter2" not in str(found.content)
        assert worker.redact(b"k" * 32, payload).refused
        with pytest.raises(RedactionLost) as lost:
            worker.redact(b"k" * 32, payload * 20, max_size=2**24, deadline_s=0.01)
        assert lost.value.marker == LOST_TIMEOUT
    finally:
        worker.close()


def test_the_default_worker_runs_isolated_with_no_key_in_argv_or_env() -> None:
    real = RedactionWorker()
    try:
        real.redact(KEY, _event("ls"))
        argv, env = real._argv, real._env
        assert argv == [sys.executable, "-I", "-m", "bladerunner.hunt.redaction_worker"]
        assert set(env) <= {"SYSTEMROOT"}
        shown = " ".join(argv) + " ".join(f"{k}={v}" for k, v in env.items())
        assert KEY.hex() not in shown and KEY.decode("latin-1") not in shown
        assert real._process is not None and real._process.popen.args == argv
    finally:
        real.close()


def test_a_hung_redaction_is_lost_by_its_deadline_and_the_worker_restarts(
    worker: RedactionWorker,
) -> None:
    assert worker.redact(KEY, _event("ls")).content is not None
    first = worker._process
    began = time.monotonic()
    with pytest.raises(RedactionLost) as lost:
        worker.redact(KEY, _event("HANG"))
    assert time.monotonic() - began < 1.0 + 1.0
    assert lost.value.marker == LOST_TIMEOUT == "[evidence lost: redaction timeout]"
    assert worker._process is not first  # started again at once
    assert worker.redact(KEY, _event("ls -l")).content is not None


def test_a_stop_request_abandons_the_redaction_at_once(worker: RedactionWorker) -> None:
    worker.redact(KEY, _event("ls"))  # started
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    began = time.monotonic()
    with pytest.raises(RedactionLost) as lost:
        worker.redact(KEY, _event("HANG"), stop=stop.is_set)
    assert time.monotonic() - began < 0.9  # well before the 1 s deadline
    assert lost.value.marker == LOST_CLOSING
    assert worker.redact(KEY, _event("ls -l")).content is not None


def test_a_worker_that_dies_is_lost_and_started_again(worker: RedactionWorker) -> None:
    with pytest.raises(RedactionLost) as lost:
        worker.redact(KEY, _event("DIE"))
    assert lost.value.marker == LOST_FAILED
    assert worker.redact(KEY, _event("ls")).content is not None


def test_a_worker_that_cannot_start_is_lost(tmp_path: Path) -> None:
    broken = RedactionWorker(argv=[str(tmp_path / "no-such-python")])
    with pytest.raises(RedactionLost) as lost:
        broken.redact(KEY, _event("ls"))
    assert lost.value.marker == LOST_FAILED
    broken.close()


def test_a_waiting_caller_gives_up_by_its_own_deadline(worker: RedactionWorker) -> None:
    worker.redact(KEY, _event("ls"))
    holder = threading.Thread(target=lambda: _swallow(worker, "HANG"), daemon=True)
    holder.start()
    time.sleep(0.1)  # the hung request holds the worker
    began = time.monotonic()
    with pytest.raises(RedactionLost) as lost:
        worker.redact(KEY, _event("ls"), stop=lambda: time.monotonic() - began > 0.2)
    assert lost.value.marker == LOST_CLOSING
    holder.join(WAIT)


def _swallow(worker: RedactionWorker, text: str) -> None:
    try:
        worker.redact(KEY, _event(text))
    except RedactionLost:
        pass


def test_the_deadline_must_be_positive() -> None:
    with pytest.raises(ValueError):
        RedactionWorker(deadline_s=0)


# --- the protocol, in process ---------------------------------------------------------------


def _serve(*lines: bytes) -> list[dict[str, Any]]:
    out = io.BytesIO()
    assert serve(io.BytesIO(b"".join(lines)), out) == 0
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_serve_answers_each_request_on_its_own_line() -> None:
    event = _event(f"curl -u {LOGIN} x")
    request = json.dumps({"key": KEY.hex(), "payload": event}).encode() + b"\n"
    answers = _serve(request)
    assert len(answers) == 1
    answer = answers[0]
    expected = Redactor(KEY).redact(event)
    assert answer == {"content": expected.content, "refused": expected.refused}


@pytest.mark.parametrize(
    "line",
    [
        b"not json\n",
        b"[]\n",
        b'{"key": "zz", "payload": {}}\n',
        b'{"key": "00", "payload": {}, "x": 1}\n',
        b'{"payload": {}}\n',
    ],
)
def test_serve_answers_a_bad_request_with_an_error(line: bytes) -> None:
    assert _serve(line) == [{"error": "bad_request"}]


def test_serve_stops_at_an_oversized_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker_module, "MAX_LINE_BYTES", 10)
    out = io.BytesIO()
    assert serve(io.BytesIO(b"x" * 50 + b"\n"), out) == 1
    assert json.loads(out.getvalue()) == {"error": "too_large"}


def test_the_module_runs_as_a_program(monkeypatch: pytest.MonkeyPatch) -> None:
    request = json.dumps({"key": KEY.hex(), "payload": "plain"}).encode() + b"\n"
    stdin, stdout = io.TextIOWrapper(io.BytesIO(request)), io.TextIOWrapper(io.BytesIO())
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    with pytest.raises(SystemExit) as done, warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)  # the module is imported already
        runpy.run_module("bladerunner.hunt.redaction_worker", run_name="__main__")
    assert done.value.code == 0
    stdout.flush()
    assert json.loads(stdout.buffer.getvalue()) == {"content": "plain", "refused": False}  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "answer",
    [b"not json\n", b"[]\n", b'{"content": 1}\n', b'{"error": "bad_request"}\n', b"x" * 100],
)
def test_an_odd_answer_is_a_failure(answer: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker_module, "MAX_ANSWER_BYTES", 64)
    odd = RedactionWorker(
        argv=[
            sys.executable,
            "-I",
            "-c",
            (
                f"import sys\nsys.stdin.buffer.readline()\nsys.stdout.buffer.write({answer!r})\n"
                "sys.stdout.buffer.flush()\nimport time\ntime.sleep(30)\n"
            ),
        ]
    )
    try:
        with pytest.raises(RedactionLost) as lost:
            odd.redact(KEY, _event("ls"))
        assert lost.value.marker == LOST_FAILED
    finally:
        odd.close()


# --- in the evidence and the session --------------------------------------------------------


def _session(tmp_path: Path, worker: RedactionWorker, seen: list[Normalized]) -> HuntSession:
    stores: list[EvidenceStore] = []

    def open_store(info: SessionInfo) -> EvidenceStore:
        store = EvidenceStore(tmp_path / "evidence", info, redaction=worker)
        stores.append(store)
        return store

    session = HuntSession(
        SCOPE,
        timedelta(minutes=30),
        opened_by="alice",
        open_recorder=open_store,
        policy=TEST_POLICY,
        mode=Mode.OBSERVE,
        on_normalized=seen.append,
    )
    session.store = stores[0]  # type: ignore[attr-defined]
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    return session


def _payload(session: HuntSession, citation: str) -> Any:
    store: EvidenceStore = session.store  # type: ignore[attr-defined]
    return read_event(store._path, int(citation.split("/")[1]))[1]["payload"]


def test_a_hung_observation_is_stored_lost_with_the_normalizer_s_fingerprint(
    tmp_path: Path, worker: RedactionWorker
) -> None:
    seen: list[Normalized] = []
    session = _session(tmp_path, worker, seen)
    store: EvidenceStore = session.store  # type: ignore[attr-defined]
    began = time.monotonic()
    citation = session.record("exec", "process", {"cmd": f"HANG {HIDDEN_TEXT}"})
    assert time.monotonic() - began < 1.0 + 1.0
    text = json.dumps(seen[-1].event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert _payload(session, citation) == {
        "evidence_lost": LOST_TIMEOUT,
        "fingerprint": store.fingerprint(text),
    }
    # The worker was started again: the next observation is redacted.
    after = _payload(session, session.record("exec", "process", {"cmd": "ls"}))
    assert "fields" in after


def test_the_fingerprint_key_is_never_written(tmp_path: Path, worker: RedactionWorker) -> None:
    seen: list[Normalized] = []
    session = _session(tmp_path, worker, seen)
    store: EvidenceStore = session.store  # type: ignore[attr-defined]
    session.record("exec", "process", {"cmd": f"curl -u {LOGIN} x"})
    session.record("exec", "process", {"cmd": "HANG"})
    session.apply(Event.ABORT, actor="alice")
    key = store._key
    for path in (tmp_path / "evidence").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert key not in data and key.hex().encode() not in data, path
            assert HIDDEN_TEXT.encode() not in data, path
    assert key.hex() not in " ".join(worker._argv)
    assert all(key.hex() not in value for value in worker._env.values())


def test_an_abort_never_waits_for_the_redactor(tmp_path: Path) -> None:
    slow = RedactionWorker(deadline_s=20.0, argv=HANGING)  # the deadline is far away
    try:
        seen: list[Normalized] = []
        session = _session(tmp_path, slow, seen)
        slow.redact(b"k" * 32, "warm up")
        recording = threading.Thread(target=lambda: _record_quietly(session, "HANG"), daemon=True)
        recording.start()
        while not seen:  # the observation is normalized: it is being redacted now
            time.sleep(0.01)
        time.sleep(0.1)
        assert recording.is_alive()
        began = time.monotonic()
        assert session.apply(Event.ABORT, actor="alice") is State.CLOSED
        recording.join(WAIT)
        assert not recording.is_alive()
        assert time.monotonic() - began < 1.0  # the seal did not wait for the 20 s deadline
        assert session.state is State.CLOSED
        store: EvidenceStore = session.store  # type: ignore[attr-defined]
        assert (store._path / "manifest.json").is_file()
    finally:
        slow.close()


def _record_quietly(session: HuntSession, text: str) -> None:
    try:
        session.record("exec", "process", {"cmd": text})
    except Exception:  # noqa: BLE001, S110 - the observation may be refused by the close
        pass


def test_without_a_worker_the_store_redacts_in_process(tmp_path: Path) -> None:
    info_store: list[EvidenceStore] = []

    def open_store(info: SessionInfo) -> EvidenceStore:
        info_store.append(EvidenceStore(tmp_path / "evidence", info))
        return info_store[0]

    session = HuntSession(
        SCOPE,
        timedelta(minutes=30),
        opened_by="alice",
        open_recorder=open_store,
        policy=TEST_POLICY,
    )
    session.apply(Event.PREPARE, actor="alice")
    redacted = info_store[0].redact_observation(_event("ls"), stop=lambda: False)
    assert isinstance(redacted, Redacted) and not redacted.refused


def test_the_lost_marker_of_an_unserializable_event_still_has_a_fingerprint(
    tmp_path: Path, worker: RedactionWorker
) -> None:
    seen: list[Normalized] = []
    session = _session(tmp_path, worker, seen)
    store: EvidenceStore = session.store  # type: ignore[attr-defined]
    lost = store._lost({"x": object()}, LOST_TIMEOUT)
    assert lost.content == {"evidence_lost": LOST_TIMEOUT, "fingerprint": store.fingerprint("")}


def test_a_payload_json_cannot_write_is_lost_before_the_worker() -> None:
    real = RedactionWorker()
    with pytest.raises(RedactionLost) as lost:
        real.redact(KEY, {"x": object()})
    assert lost.value.marker == LOST_FAILED
    assert real._process is None  # nothing was started for it


def test_a_worker_that_already_exited_is_lost_on_write() -> None:
    gone = RedactionWorker(argv=[sys.executable, "-I", "-c", "pass"])
    try:
        process = gone._started()
        process.popen.wait(WAIT)
        with pytest.raises(RedactionLost) as lost:
            gone.redact(KEY, _event("x" * 200_000))
        assert lost.value.marker == LOST_FAILED
    finally:
        gone.close()


# --- one worker per session, a deadline from receipt, a stop that kills --------


def test_a_hostile_event_in_session_a_does_not_change_session_b_s_redaction(
    tmp_path: Path,
) -> None:
    mine = RedactionWorker(deadline_s=1.0, argv=HANGING)
    theirs = RedactionWorker(deadline_s=1.0, argv=HANGING)
    try:
        seen_a: list[Normalized] = []
        seen_b: list[Normalized] = []
        session_a = _session(tmp_path / "a", mine, seen_a)
        # Session B cannot be handed session A's worker: each session owns its own.
        with pytest.raises(EvidenceError) as shared:
            _session(tmp_path / "b-shared", mine, [])
        assert isinstance(shared.value.__cause__, ValueError)
        assert "another session" in str(shared.value.__cause__)
        session_b = _session(tmp_path / "b", theirs, seen_b)
        theirs.redact(KEY, _event("warm up"))
        hostile = threading.Thread(target=lambda: _record_quietly(session_a, "HANG"), daemon=True)
        hostile.start()
        while not seen_a:  # session A's worker is hung on the hostile event
            time.sleep(0.01)
        store_b: EvidenceStore = session_b.store  # type: ignore[attr-defined]
        for text in ("ls", "id", "uname -a"):
            stored = _payload(session_b, session_b.record("exec", "process", {"cmd": text}))
            assert stored == Redactor(store_b._key).redact(seen_b[-1].event).content
        hostile.join(WAIT)
    finally:
        mine.close()
        theirs.close()


def test_the_deadline_starts_when_the_worker_receives_the_request(
    worker: RedactionWorker,
) -> None:
    worker.redact(KEY, _event("warm up"))
    holder = threading.Thread(target=lambda: _swallow(worker, "HANG"), daemon=True)
    holder.start()
    time.sleep(0.05)  # the hung request holds the worker until its own deadline, 1 s
    # Nearly all of the second request's wait is for the first one: it is not charged to it.
    try:
        outcome: object = worker.redact(KEY, _event("ls"))
    except RedactionLost as lost:
        outcome = lost.marker
    assert isinstance(outcome, Redacted)
    holder.join(WAIT)


def test_an_abort_with_a_hung_worker_returns_at_once_and_kills_it(tmp_path: Path) -> None:
    slow = RedactionWorker(deadline_s=20.0, argv=HANGING)
    try:
        seen: list[Normalized] = []
        session = _session(tmp_path, slow, seen)
        slow.redact(b"k" * 32, "warm up")
        recording = threading.Thread(target=lambda: _record_quietly(session, "HANG"), daemon=True)
        recording.start()
        while not seen:
            time.sleep(0.01)
        time.sleep(0.1)
        hung = slow._process
        assert hung is not None
        began = time.monotonic()
        assert session.apply(Event.ABORT, actor="alice") is State.CLOSED
        assert time.monotonic() - began < 0.5
        recording.join(WAIT)
        assert hung.popen.wait(WAIT) is not None  # killed, not left to its 20 s deadline
        assert slow._process is None  # and not started again for a closed session
        with pytest.raises(RedactionLost) as lost:
            slow.redact(KEY, _event("ls"))
        assert lost.value.marker == LOST_CLOSING
    finally:
        slow.close()


def test_a_closed_worker_starts_nothing(worker: RedactionWorker) -> None:
    worker.redact(KEY, _event("warm up"))
    process = worker._process
    assert process is not None
    worker.close()
    with pytest.raises(RedactionLost) as lost:
        worker._started()
    assert lost.value.marker == LOST_CLOSING
    with pytest.raises(RedactionLost) as given_up:  # a request that close already let go of
        worker._check(None, process)
    assert given_up.value.marker == LOST_CLOSING
    assert worker._process is None


def test_a_worker_closed_while_its_process_starts_kills_that_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    racing = RedactionWorker(argv=HANGING)
    started: list[Any] = []
    real = worker_module._Process

    def start_then_close(argv: list[str], env: dict[str, str]) -> Any:
        process = real(argv, env)
        started.append(process)
        racing.close()  # an abort lands between the spawn and the assignment
        return process

    monkeypatch.setattr(worker_module, "_Process", start_then_close)
    with pytest.raises(RedactionLost) as lost:
        racing.redact(KEY, _event("ls"))
    assert lost.value.marker == LOST_CLOSING
    assert racing._process is None
    assert started[0].popen.wait(WAIT) is not None
