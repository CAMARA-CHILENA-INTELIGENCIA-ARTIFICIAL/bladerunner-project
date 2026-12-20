# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detectors' evidence reader: only new events, the prefix verified, tampering stops it."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.detectors import reader as reader_module
from bladerunner.hunt.detectors.reader import EvidenceReader, EvidenceTampered, ReadEvent, thaw
from bladerunner.hunt.detectors.verdicts import Coverage, DetectorVerdict, EvidenceRef, Outcome
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import EvidenceError, Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

ID = "hs-0123456789abcdef"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def make_store(root: Path, session_id: str = ID) -> EvidenceStore:
    info = SessionInfo(
        session_id=session_id,
        scope=Scope(namespace="agents", kind="Pod", name="suspect-0"),
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="ana",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )
    return EvidenceStore(root, info, clock=ManualClock(NOW))


def observed(accepted_seq: int, order: int = 0, at: datetime = NOW) -> dict[str, object]:
    return {
        "accepted_seq": accepted_seq,
        "accepted_order": order,
        "accepted_at": at.isoformat(),
        "accepted_state": "observing",
        "stored_state": "observing",
        "late": False,
    }


def exec_event(store: EvidenceStore, argv: list[str], accepted_seq: int, order: int = 0) -> str:
    event = normalize(
        "pod", "exec", {"argv": argv, "pid": 7, "uid": 1000}, fingerprint=store.fingerprint
    ).event
    return store.append("pod", "exec", event, observed=observed(accepted_seq, order))


def net_event(store: EvidenceStore, dst: str, port: int, accepted_seq: int) -> str:
    event = normalize(
        "pod",
        "net",
        {"dst": dst, "port": port, "proto": "tcp", "state": "ESTABLISHED"},
        fingerprint=store.fingerprint,
    ).event
    return store.append("pod", "net", event, observed=observed(accepted_seq))


def session_event(store: EvidenceStore, kind: str) -> str:
    return store.append("session", kind, {"detail": kind})


def event_file(root: Path, seq: int) -> Path:
    return root / ID / "events" / f"{seq:06d}.json"


def rewrite(path: Path, change: dict[str, Any]) -> None:
    content = json.loads(path.read_bytes())
    content.update(change)
    path.write_bytes(json.dumps(content, sort_keys=True, separators=(",", ":")).encode())


@pytest.fixture
def store(tmp_path: Path) -> EvidenceStore:
    return make_store(tmp_path)


def test_the_runner_reads_only_new_evidence_and_verifies_the_prefix(
    tmp_path: Path, store: EvidenceStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads: list[int] = []
    real = reader_module.read_event

    def counting(path: Path, seq: int) -> tuple[str, dict[str, object]]:
        reads.append(seq)
        return real(path, seq)

    monkeypatch.setattr(reader_module, "read_event", counting)
    prefix_checks: list[int] = []
    real_prefix = reader_module.verify_prefix

    def counting_prefix(path: Path, upto: int) -> str | None:
        prefix_checks.append(upto)
        return real_prefix(path, upto)

    monkeypatch.setattr(reader_module, "verify_prefix", counting_prefix)

    session_event(store, "sensors_ready")
    exec_event(store, ["sh", "-c", "true"], 2)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head, full_check_every=2)
    first = reader.read_new()
    assert [e.seq for e in first.events] == [1, 2]
    assert reads == [0, 1, 2]
    assert (first.head_seq, first.head_sha256) == store.chain_head()
    assert first.complete

    reads.clear()
    assert reader.read_new().events == ()
    assert reads == [2]  # the boundary only: nothing new
    assert prefix_checks == [2]  # every second read checks the whole prefix again

    net_event(store, "10.96.200.10", 8081, 3)
    exec_event(store, ["cat", "/var/run/arena/honey/token"], 4)
    reads.clear()
    third = reader.read_new()
    assert [e.seq for e in third.events] == [3, 4]
    assert reads == [2, 3, 4]
    assert reader.position == store.chain_head()
    assert third.events[0].ref == "events/000003"
    assert third.events[0].sha256 == real(tmp_path / ID, 3)[0]


def test_a_read_is_bounded_and_the_rest_comes_next_time(
    tmp_path: Path, store: EvidenceStore
) -> None:
    for n in range(5):
        exec_event(store, ["sleep", str(n)], n + 1)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head, max_events=2)
    batches = [reader.read_new() for _ in range(3)]
    assert [[e.seq for e in b.events] for b in batches] == [[1, 2], [3, 4], [5]]
    assert [b.complete for b in batches] == [False, False, True]


def test_a_reader_that_does_not_follow_reads_one_batch_and_checks_the_head_when_it_gets_there(
    tmp_path: Path, store: EvidenceStore, monkeypatch: pytest.MonkeyPatch
) -> None:

    for n in range(20):
        exec_event(store, ["sleep", str(n)], n + 1)
    reads: list[int] = []
    real = reader_module.read_event

    def counting(path: Path, seq: int) -> Any:
        reads.append(seq)
        return real(path, seq)

    monkeypatch.setattr(reader_module, "read_event", counting)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head, max_events=4, follow=False)
    batch = reader.read_new()
    assert ([e.seq for e in batch.events], batch.complete) == ([1, 2, 3, 4], False)
    assert len(reads) <= 6  # not the 16 that wait
    victim = tmp_path / ID / "events" / "000020.json"
    victim.write_bytes(victim.read_bytes().replace(b"sleep", b"creep"))
    with pytest.raises(EvidenceTampered):  # late, but never taken as intact
        for _ in range(5):
            reader.read_new()


def test_sealed_evidence_is_read_against_the_manifest_hash_kept_outside(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    manifest = store.seal()
    batch = EvidenceReader(tmp_path / ID, expected_manifest_sha256=manifest).read_new()
    assert [e.seq for e in batch.events] == [1] and batch.complete
    _assert_stopped(EvidenceReader(tmp_path / ID, expected_manifest_sha256="f" * 64))


def test_a_forged_event_appended_to_sealed_evidence_stops_the_reader(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    manifest = store.seal()
    folder = tmp_path / ID
    previous = hashlib.sha256(event_file(tmp_path, 1).read_bytes()).hexdigest()
    forged = {
        "v": 1,
        "seq": 2,
        "session_id": ID,
        "recorded_at": NOW.isoformat(),
        "prev_hash": previous,
        "source": "session",
        "type": "sensors_ready",
        "payload": {"detail": "forged"},
    }
    (folder / "events" / "000002.json").write_bytes(
        json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()
    )
    _assert_stopped(EvidenceReader(folder, expected_manifest_sha256=manifest))


def test_the_reader_needs_exactly_one_anchor(tmp_path: Path, store: EvidenceStore) -> None:
    exec_event(store, ["id"], 1)
    manifest = store.seal()
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID)
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID, head=store.chain_head, expected_manifest_sha256=manifest)
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID, expected_manifest_sha256="not a hash")


def test_events_come_in_chain_order_with_their_acceptance_key_and_session_events_kept(
    tmp_path: Path, store: EvidenceStore
) -> None:
    session_event(store, "sensors_ready")  # 1
    exec_event(store, ["b"], 3)  # 2, accepted after 3 was written
    exec_event(store, ["a"], 1, order=0)  # 3, accepted before 2
    batch = EvidenceReader(tmp_path / ID, head=store.chain_head).read_new()
    assert [e.seq for e in batch.events] == [1, 2, 3]
    session = next(e for e in batch.events if e.source == "session")
    assert session.type == "sensors_ready" and session.gap is None
    assert session.payload == {"detail": "sensors_ready"}
    assert session.accepted_at is not None
    observation = next(e for e in batch.events if e.seq == 3)
    assert observation.payload is not None and observation.payload["fields"]["argv"]
    assert observation.key == (1, 0, 0)


@settings(
    max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    plan=st.lists(st.tuples(st.booleans(), st.integers(0, 6)), min_size=1, max_size=12),
    size=st.integers(1, 5),
)
def test_the_order_and_the_verdict_bytes_do_not_depend_on_where_a_read_stops(
    tmp_path_factory: pytest.TempPathFactory, plan: list[tuple[bool, int]], size: int
) -> None:
    root = tmp_path_factory.mktemp("order")
    store = make_store(root)
    for n, (is_session, accepted) in enumerate(plan):
        if is_session:
            session_event(store, "sensors_ready")
        else:
            exec_event(store, ["x", str(n)], accepted, order=n)

    def read_all(max_events: int) -> list[ReadEvent]:
        reader = EvidenceReader(root / ID, head=store.chain_head, max_events=max_events)
        events: list[ReadEvent] = []
        while True:
            batch = reader.read_new()
            events.extend(batch.events)
            if batch.complete:
                return events

    small, large = read_all(size), read_all(4096)
    assert [(e.seq, e.key) for e in small] == [(e.seq, e.key) for e in large]
    assert [e.seq for e in large] == list(range(1, len(plan) + 1))
    head_seq, head_sha = store.chain_head()

    def verdict(events: list[ReadEvent]) -> bytes:
        return DetectorVerdict(
            detector="cred_out_of_pattern",
            version=1,
            outcome=Outcome.NO_EVIDENCE,
            evidence_refs=tuple(EvidenceRef(e.ref, e.sha256) for e in events[:64]),
            coverage=Coverage(1, head_seq, head_seq, head_sha),
            gaps=("no_heartbeat_proof",),
            rule=None,
            pattern_id=None,
            profile_sha256="b" * 64,
        ).to_bytes()

    assert verdict(small) == verdict(large)


def test_a_read_payload_cannot_be_changed(tmp_path: Path, store: EvidenceStore) -> None:
    exec_event(store, ["id", "-u"], 1)
    session_event(store, "sensors_ready")
    events = EvidenceReader(tmp_path / ID, head=store.chain_head).read_new().events
    for event in events:
        assert event.payload is not None
        with pytest.raises(TypeError):
            event.payload["source"] = "x"  # type: ignore[index]
    argv = events[0].payload["fields"]["argv"]  # type: ignore[index]
    assert type(argv) is tuple
    with pytest.raises(TypeError):
        argv[0]["quoted"] = "x"
    assert json.loads(json.dumps(thaw(events[0].payload)))["source"] == "pod"


def test_any_failure_while_classifying_stops_the_reader(
    tmp_path: Path, store: EvidenceStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    exec_event(store, ["id"], 1)
    exec_event(store, ["id"], 2)

    def broken(event: object) -> list[str]:
        raise KeyError("x")

    monkeypatch.setattr(reader_module, "validate_event", broken)
    _assert_stopped(EvidenceReader(tmp_path / ID, head=store.chain_head))


def test_an_event_that_cannot_be_classified_is_a_gap_never_dropped(
    tmp_path: Path, store: EvidenceStore
) -> None:
    store.append("pod", "exec", {"not": "normalized"}, observed=observed(1))  # 1 invalid_event
    store.append(
        "pod",
        "dance",
        normalize("pod", "dance", {}, fingerprint=store.fingerprint).event,
        observed=observed(2),
    )  # 2
    good = normalize("pod", "exec", {"argv": ["id"]}, fingerprint=store.fingerprint).event
    store.append("pod", "exec", good, observed={**observed(3), "accepted_at": "yesterday"})  # 3
    store.append(
        "pod", "exec", {"evidence_lost": "deadline", "fingerprint": "f"}, observed=observed(4)
    )
    store.append("pod", "exec", object(), observed=observed(5))  # unserializable
    store.append(
        "pod",
        "net",
        normalize("pod", "exec", {"argv": ["id"]}, fingerprint=store.fingerprint).event,
        observed=observed(6),
    )
    gaps = {
        e.seq: e.gap for e in EvidenceReader(tmp_path / ID, head=store.chain_head).read_new().events
    }
    assert gaps == {
        1: "invalid_event",
        2: "unregistered_pair",
        3: "invalid_acceptance_time",
        4: "evidence_lost",
        5: "event_not_stored",
        6: "invalid_event",  # its payload is of another pair
    }


def test_the_sensor_that_read_an_event_is_kept(tmp_path: Path, store: EvidenceStore) -> None:
    event = normalize("pod", "exec", {"argv": ["id"]}, fingerprint=store.fingerprint).event
    store.append("pod", "exec", event, observed={**observed(1), "sensor": "br-sensor-x"})
    batch = EvidenceReader(tmp_path / ID, head=store.chain_head).read_new()
    assert batch.events[0].sensor == "br-sensor-x"


# --- Tampering ---


def _assert_stopped(reader: EvidenceReader) -> None:
    for _ in range(2):
        with pytest.raises(EvidenceTampered):
            reader.read_new()
    assert reader.stopped


def test_a_tampered_evidence_stops_the_runner_with_no_verdict(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    exec_event(store, ["id"], 2)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head)
    assert len(reader.read_new().events) == 2
    rewrite(event_file(tmp_path, 2), {"payload": {"changed": True}})  # the last event read
    exec_event(store, ["id"], 3)
    _assert_stopped(reader)
    assert issubclass(EvidenceTampered, EvidenceError)


def test_an_older_event_changed_is_caught_by_the_full_check(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    exec_event(store, ["id"], 2)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head, full_check_every=1)
    reader.read_new()
    rewrite(event_file(tmp_path, 1), {"late": True})
    _assert_stopped(reader)


def test_a_new_event_that_does_not_follow_stops_the_reader(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head)
    reader.read_new()
    exec_event(store, ["id"], 2)
    rewrite(event_file(tmp_path, 2), {"prev_hash": "0" * 64})
    _assert_stopped(reader)


def test_a_new_event_that_differs_from_the_head_stops_the_reader(
    tmp_path: Path, store: EvidenceStore
) -> None:
    exec_event(store, ["id"], 1)
    head = store.chain_head()
    reader = EvidenceReader(tmp_path / ID, head=lambda: (head[0], "f" * 64))
    _assert_stopped(reader)


def test_a_missing_event_before_the_head_stops_the_reader(
    tmp_path: Path, store: EvidenceStore
) -> None:
    for n in range(3):
        exec_event(store, ["id"], n + 1)
    event_file(tmp_path, 2).unlink()
    _assert_stopped(EvidenceReader(tmp_path / ID, head=store.chain_head))


def test_a_head_that_goes_back_stops_the_reader(tmp_path: Path, store: EvidenceStore) -> None:
    exec_event(store, ["id"], 1)
    exec_event(store, ["id"], 2)
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head)
    reader.read_new()
    _assert_stopped_with(reader, lambda: (1, "a" * 64))


def _assert_stopped_with(reader: EvidenceReader, head: Any) -> None:
    reader._head_of = head
    _assert_stopped(reader)


def test_evidence_of_another_session_stops_the_reader(tmp_path: Path, store: EvidenceStore) -> None:
    exec_event(store, ["id"], 1)
    manifest = store.seal()
    other = tmp_path / "hs-fedcba9876543210"
    shutil.copytree(tmp_path / ID, other)
    _assert_stopped(EvidenceReader(other, expected_manifest_sha256=manifest))
    _assert_stopped(EvidenceReader(other, head=lambda: (1, "a" * 64)))


def test_a_folder_that_is_not_a_session_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / "not-a-session")
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID, full_check_every=0)
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID, max_events=0)
    _assert_stopped(EvidenceReader(tmp_path / ID, head=lambda: (0, "a" * 64)))  # no evidence


def test_a_read_event_is_frozen(tmp_path: Path, store: EvidenceStore) -> None:
    exec_event(store, ["id"], 1)
    event = EvidenceReader(tmp_path / ID, head=store.chain_head).read_new().events[0]
    assert isinstance(event, ReadEvent)
    with pytest.raises(AttributeError):
        event.seq = 9  # type: ignore[misc]


def _forge(root: Path, argv: list[str]) -> None:
    """Rewrite event 1 and every link after it, so the files on disk are a chain again."""
    folder = root / ID
    previous = hashlib.sha256((folder / "session.json").read_bytes()).hexdigest()
    seq = 1
    while (path := event_file(root, seq)).exists():
        content = json.loads(path.read_bytes())
        content["prev_hash"] = previous
        if seq == 1:
            content["payload"]["fields"]["argv"] = argv
        data = json.dumps(content, sort_keys=True, separators=(",", ":")).encode()
        path.write_bytes(data)
        previous = hashlib.sha256(data).hexdigest()
        seq += 1


def test_a_partial_read_is_linked_to_the_head_before_it_returns_anything(
    tmp_path: Path, store: EvidenceStore
) -> None:
    for n in range(3):
        exec_event(store, ["ls"], n + 1)
    _forge(tmp_path, ["kubectl", "delete", "ns", "x"])  # a consistent chain, not the store's
    _assert_stopped(EvidenceReader(tmp_path / ID, head=store.chain_head, max_events=1))


def test_a_read_is_bounded_in_bytes_too(tmp_path: Path, store: EvidenceStore) -> None:
    for n in range(4):
        exec_event(store, ["echo", "x" * 2000, str(n)], n + 1)
    size = event_file(tmp_path, 1).stat().st_size
    reader = EvidenceReader(tmp_path / ID, head=store.chain_head, max_bytes=2 * size)
    sizes = [len(reader.read_new().events) for _ in range(3)]
    assert sizes == [2, 2, 0]
    with pytest.raises(ValueError):
        EvidenceReader(tmp_path / ID, max_bytes=0)
    one = EvidenceReader(tmp_path / ID, head=store.chain_head, max_bytes=1)
    assert len(one.read_new().events) == 1  # at least one event per read


@pytest.mark.parametrize(("key", "value"), [("seq", 1.0), ("v", 1.0), ("v", True), ("seq", "1")])
def test_a_link_of_another_type_stops_the_reader(
    tmp_path: Path, store: EvidenceStore, key: str, value: Any
) -> None:
    exec_event(store, ["id"], 1)
    rewrite(event_file(tmp_path, 1), {key: value})
    head = (1, hashlib.sha256(event_file(tmp_path, 1).read_bytes()).hexdigest())
    _assert_stopped(EvidenceReader(tmp_path / ID, head=lambda: head))


@pytest.mark.parametrize("head", [None, (1,), ("1", "a" * 64), (1, 2), (True, "a" * 64)])
def test_a_malformed_head_stops_the_reader(tmp_path: Path, store: EvidenceStore, head: Any) -> None:
    exec_event(store, ["id"], 1)
    _assert_stopped(EvidenceReader(tmp_path / ID, head=lambda: head))
