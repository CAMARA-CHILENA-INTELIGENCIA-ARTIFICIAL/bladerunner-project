# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property tests: any change to the files of a sealed session is found, any payload is kept."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.session import Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

ID = "hs-0123456789abcdef"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
INFO = SessionInfo(
    session_id=ID,
    scope=Scope(namespace="agents", kind="Pod", name="suspect-0"),
    mode=Mode.OBSERVE,
    trigger=Trigger.OPERATOR,
    opened_by="ana",
    created_at=NOW,
    expires_at=NOW + timedelta(hours=1),
    policy_version=TEST_POLICY.version,
    policy_sha256=TEST_POLICY.sha256,
)
_SETTINGS = settings(deadline=None, derandomize=True, max_examples=300)

_EVENTS = st.integers(min_value=1, max_value=6)
_OFFSET = st.integers(min_value=0, max_value=10**6)
_BYTES = st.binary(min_size=1, max_size=8)
# Names and shapes that redaction acts on, so that payloads with secrets are also drawn.
_SENSITIVE = st.sampled_from(
    ["password", "token", "api_key=abc", "Bearer abc", "--password", "db://u:p@host/db"]
)
_TEXT = st.text(max_size=20) | _SENSITIVE
_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | _TEXT,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(_TEXT, children, max_size=4),
    max_leaves=12,
)


@contextmanager
def sealed_session(events: int) -> Iterator[tuple[Path, str]]:
    """A sealed session in its own directory, and the hash of its manifest."""
    with tempfile.TemporaryDirectory() as root:
        store = EvidenceStore(Path(root), INFO, clock=ManualClock(NOW))
        for number in range(events):
            store.append("sensor", "log", {"number": number})
        yield Path(root) / ID, store.seal()


def _files(events: int, *, manifest: bool) -> list[str]:
    names = ["session.json", *(f"events/{number:06d}.json" for number in range(1, events + 1))]
    return [*names, "manifest.json"] if manifest else names


@st.composite
def _tampering(draw: st.DrawFn, names: list[str], *, whole: bool) -> tuple[Any, ...]:
    """One change that always alters something: a bad byte, a cut, an addition, a swap, a loss."""
    kinds = ["flip", "insert", "remove", "append", "delete", "swap", "extra", "rmdir_events"]
    kind = draw(st.sampled_from([*kinds, "rmdir", "forge"] if whole else kinds))
    index = draw(st.integers(min_value=0, max_value=len(names) - 1))
    if kind == "flip":
        return kind, names[index], draw(_OFFSET), draw(st.integers(min_value=1, max_value=255))
    if kind in ("insert", "remove"):
        return kind, names[index], draw(_OFFSET), draw(_BYTES)
    if kind in ("append", "delete"):
        return kind, names[index], draw(_BYTES)
    if kind == "swap":
        # A different file, so that the swap is never a no-op: every file has its own content.
        other = (index + draw(st.integers(min_value=1, max_value=len(names) - 1))) % len(names)
        return kind, names[index], names[other]
    if kind == "extra":
        return kind, draw(st.sampled_from(["extra.txt", "events/extra.json", "events/000099.json"]))
    # A whole other session under the same id, sealed and consistent: only the hash gives it away.
    return kind, draw(_EVENTS)


def _tamper(session: Path, change: tuple[Any, ...]) -> None:
    kind = change[0]
    if kind == "forge":
        with tempfile.TemporaryDirectory() as root:
            store = EvidenceStore(Path(root), INFO.model_copy(update={"opened_by": "mallory"}))
            for number in range(change[1]):
                store.append("sensor", "log", {"number": -number})
            store.seal()
            shutil.rmtree(session)
            shutil.copytree(Path(root) / ID, session)
    elif kind == "rmdir":
        shutil.rmtree(session)
    elif kind == "rmdir_events":
        shutil.rmtree(session / "events")
    elif kind == "extra":
        (session / change[1]).write_bytes(b"{}")
    elif kind == "swap":
        first, second = session / change[1], session / change[2]
        first_data, second_data = first.read_bytes(), second.read_bytes()
        assert first_data != second_data
        first.write_bytes(second_data)
        second.write_bytes(first_data)
    else:
        path = session / change[1]
        data = path.read_bytes()
        if kind == "delete":
            path.unlink()
            return
        if kind == "append":
            changed = data + change[2]
        else:
            where = change[2] % (len(data) + 1)
            if kind == "insert":
                changed = data[:where] + change[3] + data[where:]
            elif kind == "remove":
                where %= len(data)  # the file is never empty
                changed = data[:where] + data[where + len(change[3]) :]
            else:  # flip
                where %= len(data)
                changed = data[:where] + bytes([data[where] ^ change[3]]) + data[where + 1 :]
        assert changed != data
        path.write_bytes(changed)


@_SETTINGS
@given(events=_EVENTS, data=st.data())
def test_any_change_is_found_when_the_manifest_hash_is_kept_outside(
    events: int, data: st.DataObject
) -> None:
    """Even a manifest rewritten to match: the copy of its hash is out of reach."""
    change = data.draw(_tampering(_files(events, manifest=True), whole=True))
    with sealed_session(events) as (session, manifest_sha256):
        assert verify_evidence(session, expected_manifest_sha256=manifest_sha256) == []
        _tamper(session, change)
        assert verify_evidence(session, expected_manifest_sha256=manifest_sha256), change


@_SETTINGS
@given(events=_EVENTS, data=st.data())
def test_any_change_that_leaves_the_manifest_alone_is_found_without_its_hash(
    events: int, data: st.DataObject
) -> None:
    change = data.draw(_tampering(_files(events, manifest=False), whole=False))
    with sealed_session(events) as (session, _):
        assert verify_evidence(session) == []
        _tamper(session, change)
        assert verify_evidence(session), change


@_SETTINGS
@given(payloads=st.lists(_JSON, min_size=1, max_size=6))
def test_any_json_payload_is_stored_whole_and_verifies(payloads: list[object]) -> None:
    """Whole is what redaction leaves of it; a payload that it refuses becomes ``unserializable``."""
    with tempfile.TemporaryDirectory() as root:
        store = EvidenceStore(Path(root), INFO, clock=ManualClock(NOW))
        expected = []
        for payload in payloads:
            wrapped = {"value": payload}
            store.append("sensor", "log", wrapped)
            # The payload as it is stored: redacted, or nothing if redaction refused it.
            redacted = store._redactor.redact(wrapped)
            expected.append(None if redacted.refused else redacted.content)
        digest = store.seal()

        session = Path(root) / ID
        assert verify_evidence(session, expected_manifest_sha256=digest) == []
        for number, want in enumerate(expected, start=1):
            event = json.loads((session / f"events/{number:06d}.json").read_text("ascii"))
            if want is None:
                assert event["type"] == "unserializable"
                assert event["payload"] == {"type": "log", "reason": "redaction_refused"}
            else:
                assert event["type"] == "log"
                assert event["payload"] == want


def recomputed(session: Path, upto: int) -> str:
    """The hash of event ``upto`` by following the chain, without the library's checks."""
    names = ["session.json", *(f"events/{seq:06d}.json" for seq in range(1, upto + 1))]
    digest = ""
    for seq, name in enumerate(names):
        data = (session / name).read_bytes()
        if seq:
            assert json.loads(data)["prev_hash"] == digest
        digest = hashlib.sha256(data).hexdigest()
    return digest


@_SETTINGS
@given(events=st.integers(min_value=0, max_value=6), pick=_OFFSET, where=_OFFSET, bit=_BYTES)
def test_a_prefix_is_the_recomputed_chain_and_any_change_in_it_is_found(
    events: int, pick: int, where: int, bit: bytes
) -> None:
    with tempfile.TemporaryDirectory() as root:
        store = EvidenceStore(Path(root), INFO, clock=ManualClock(NOW))
        for number in range(events):
            store.append("sensor", "log", {"number": number})
        session = Path(root) / ID
        upto = pick % (events + 1)
        assert store.chain_head()[0] == events
        assert store.verify_prefix(upto) == recomputed(session, upto)
        assert store.verify_prefix(events + 1) is None

        def file_of(seq: int) -> Path:
            return session / ("session.json" if seq == 0 else f"events/{seq:06d}.json")

        # A change after the checkpoint does not touch it.
        for later in range(upto + 1, events + 1):
            target = file_of(later)
            data = bytearray(target.read_bytes())
            data[where % len(data)] ^= bit[0] or 1
            target.write_bytes(bytes(data))
        assert store.verify_prefix(upto) == recomputed(session, upto)

        # A change up to it does: before it, the next file stops following; at it, the hash differs.
        changed = where % (upto + 1)
        original = store.verify_prefix(upto)
        target = file_of(changed)
        data = bytearray(target.read_bytes())
        data[where % len(data)] ^= bit[0] or 1
        target.write_bytes(bytes(data))
        found = store.verify_prefix(upto)
        assert found != original
        if changed < upto:
            assert found is None
