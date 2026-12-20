# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed approval payload v2: what an operator signs, byte for byte."""

from __future__ import annotations

import copy
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bladerunner.approval import payload as payload_module
from bladerunner.approval.canonical import canonical
from bladerunner.approval.payload import (
    ApprovalPayload,
    EvidenceRef,
    PayloadError,
    parse_payload,
    payload_bytes,
)
from bladerunner.hunt import proposals
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.proposals import ProposalRecord, TargetRef
from bladerunner.hunt.session import Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

SHA = "a" * 64
OTHER_SHA = "b" * 64
NONCE = "0123456789abcdef" * 2
CORROBORATIONS_SHA = "c" * 64


def target() -> dict[str, Any]:
    return {
        "cluster": "local",
        "namespace": "agents",
        "kind": "Pod",
        "name": "suspect-0",
        "uid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
    }


def raw(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "v": 2,
        "session_id": "hs-0123456789abcdef",
        "proposal_id": "pr-1",
        "action": "quarantine",
        "rung": 3,
        "target": target(),
        "evidence": {"seq": 7, "sha256": SHA},
        "skip_from_rung": None,
        "justification_sha256": None,
        "corroborations_sha256": CORROBORATIONS_SHA,
        "nonce": NONCE,
        "issued_at": "2026-01-02T03:04:05Z",
        "expires_at": "2026-01-02T03:09:05Z",
        "session_expires_at": None,
    }
    data.update(changes)
    return data


def encode(data: dict[str, Any]) -> bytes:
    return canonical(data)


def test_payload_round_trips_canonically() -> None:
    data = encode(raw())
    parsed = parse_payload(data)
    assert isinstance(parsed, ApprovalPayload)
    assert parsed.evidence == EvidenceRef(seq=7, sha256=SHA)
    assert parsed.target == TargetRef(**target())
    assert payload_bytes(parsed) == data


def test_round_trip_with_skip_and_extend_ttl() -> None:
    skip = encode(raw(skip_from_rung=1, justification_sha256=OTHER_SHA))
    assert payload_bytes(parse_payload(skip)) == skip
    extend = encode(
        raw(
            action="extend_ttl",
            rung=0,
            proposal_id=None,
            corroborations_sha256=None,
            session_expires_at="2026-01-02T04:04:05Z",
        )
    )
    assert payload_bytes(parse_payload(extend)) == extend


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b" " + b,
        lambda b: b.replace(b'"v":2', b'"v": 2'),
        lambda b: b"\xef\xbb\xbf" + b,
        lambda b: b + b"\r\n",
        lambda b: b + b"\n",
        lambda b: b'{"v":2,' + b[1:].replace(b',"v":2}', b"}"),
        lambda b: b.replace(b'"action":"quarantine"', b'"action":"quarantin\\u0065"'),
    ],
    ids=["leading-space", "spacing", "bom", "crlf", "lf", "key-order", "escape"],
)
def test_non_canonical_bytes_are_refused(mutate: Any) -> None:
    with pytest.raises(PayloadError):
        parse_payload(mutate(encode(raw())))


@pytest.mark.parametrize("data", [b"", b"not json", b"\xff\xfe", b"[]", b"1", b"null", b'{"v":'])
def test_garbage_is_refused(data: bytes) -> None:
    with pytest.raises(PayloadError):
        parse_payload(data)


def test_floats_and_oversized_numbers_are_refused() -> None:
    with pytest.raises(PayloadError):
        parse_payload(b'{"v":1.0}')
    with pytest.raises(PayloadError):
        parse_payload(json.dumps(raw(rung=3.0), sort_keys=True, separators=(",", ":")).encode())


def _text(**changes: Any) -> str:
    return encode(raw(**changes)).decode("utf-8")


@pytest.mark.parametrize(
    "data",
    [
        _text().replace('"v":2', '"v":2,"v":2').encode(),
        _text().replace('"rung":3', '"rung":NaN').encode(),
        _text().replace('"rung":3', '"rung":9007199254740992').encode(),
        _text().replace('"rung":3', '"rung":99999999999999999999999').encode(),
        _text().replace('"action":"quarantine"', '"action":"\\ud800"').encode(),
        b'{"v":1,"x":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
    ],
    ids=["duplicate-key", "nan", "int-over-2-53", "huge-int", "lone-surrogate", "depth-bomb"],
)
def test_hostile_payload_text_is_refused(data: bytes) -> None:
    with pytest.raises(PayloadError):
        parse_payload(data)


def test_unknown_key_is_refused() -> None:
    for data in (raw(extra=1), raw(target={**target(), "extra": "x"})):
        with pytest.raises(PayloadError):
            parse_payload(encode(data))
    bad = raw()
    bad["evidence"]["extra"] = 1
    with pytest.raises(PayloadError):
        parse_payload(encode(bad))


def test_missing_key_is_refused() -> None:
    data = raw()
    del data["nonce"]
    with pytest.raises(PayloadError):
        parse_payload(encode(data))


@pytest.mark.parametrize(
    "changes",
    [
        {"v": 1},
        {"v": 3},
        {"v": True},
        {"v": "2"},
        {"corroborations_sha256": "A" * 64},
        {"corroborations_sha256": "a" * 63},
        {"rung": "3"},
        {"rung": True},
        {"rung": 5},
        {"rung": -1},
        {"nonce": "A" * 32},
        {"nonce": "a" * 31},
        {"nonce": "a" * 33},
        {"session_id": "x"},
        {"proposal_id": "pr-"},
        {"proposal_id": "pr-1234567890"},
        {"action": ""},
        {"evidence": {"seq": -1, "sha256": SHA}},
        {"evidence": {"seq": "1", "sha256": SHA}},
        {"evidence": {"seq": 1, "sha256": "A" * 64}},
        {"evidence": {"seq": 1, "sha256": "a" * 63}},
        {"target": {**target(), "uid": "UPPER"}},
        {"target": {**target(), "cluster": "Bad_Cluster"}},
        {"target": {**target(), "uid": ""}},
        {"skip_from_rung": 1},
        {"justification_sha256": OTHER_SHA},
        {"skip_from_rung": 9, "justification_sha256": OTHER_SHA},
        {"skip_from_rung": 1, "justification_sha256": "Z" * 64},
        {"session_expires_at": "2026-01-02T04:04:05Z"},
        {"proposal_id": None},
    ],
)
def test_invalid_fields_are_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(PayloadError):
        parse_payload(encode(raw(**changes)))


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-01-02T03:04:05",
        "2026-01-02T03:04:05.123Z",
        "2026-01-02T03:04:05+00:00",
        "2026-01-02 03:04:05Z",
        "2026-01-02T03:04:05z",
        "2026-13-02T03:04:05Z",
        "2026-02-30T03:04:05Z",
        "2026-01-02T25:04:05Z",
        "2026-01-02T03:04:60Z",
        "26-01-02T03:04:05Z",
        "",
        "2026-01-02T03:04:05Z\n",
    ],
)
def test_dates_must_be_utc_without_fraction(stamp: str) -> None:
    with pytest.raises(PayloadError):
        parse_payload(encode(raw(issued_at=stamp)))
    with pytest.raises(PayloadError):
        parse_payload(encode(raw(expires_at=stamp)))
    extend = raw(
        action="extend_ttl",
        rung=0,
        proposal_id=None,
        corroborations_sha256=None,
        session_expires_at=stamp,
    )
    with pytest.raises(PayloadError):
        parse_payload(encode(extend))


def extend_data(**changes: Any) -> dict[str, Any]:
    data = raw(
        action="extend_ttl",
        rung=0,
        proposal_id=None,
        corroborations_sha256=None,
        session_expires_at="2026-01-02T04:04:05Z",
    )
    data.update(changes)
    return data


def test_extend_ttl_requires_rung_zero_null_proposal_and_session_expiry() -> None:
    parse_payload(encode(extend_data()))
    for changes in (
        {"rung": 1},
        {"proposal_id": "pr-1"},
        {"session_expires_at": None},
    ):
        with pytest.raises(PayloadError):
            parse_payload(encode(extend_data(**changes)))
    # A rung 0 or a missing proposal does not make another action an extension.
    for changes in ({"rung": 0}, {"proposal_id": None}):
        with pytest.raises(PayloadError):
            parse_payload(encode(raw(**changes)))


def test_rung_zero_allows_extend_ttl_and_promote_enforce_only() -> None:
    # ADR-015: a promotion is rung 0, with no proposal or verdicts, and names the current expiry.
    parse_payload(encode(extend_data(action="promote_enforce")))
    for changes in (
        {"rung": 1},
        {"proposal_id": "pr-1"},
        {"session_expires_at": None},
        {"corroborations_sha256": CORROBORATIONS_SHA},
        {"skip_from_rung": 0, "justification_sha256": SHA},
    ):
        with pytest.raises(PayloadError):
            parse_payload(encode(extend_data(action="promote_enforce", **changes)))
    with pytest.raises(PayloadError):
        parse_payload(encode(extend_data(skip_from_rung=0, justification_sha256=SHA)))
    for action in ("quarantine", "suspend", "promote", "enforce"):
        with pytest.raises(PayloadError):
            parse_payload(encode(extend_data(action=action)))


def release_data(**changes: Any) -> dict[str, Any]:
    return extend_data(**{"action": "release_containment", "applied": ["dc-1", "dc-2"], **changes})


def test_a_release_names_what_was_applied_and_no_other_payload_does() -> None:
    # ADR-016 item 9: rung 0, one session, the session's expiry, and the decisions it releases.
    data = encode(release_data())
    parsed = parse_payload(data)
    assert parsed.applied == ("dc-1", "dc-2")
    assert payload_bytes(parsed) == data
    for changes in (
        {"applied": None},
        {"applied": []},
        {"applied": ["dc-1", "dc-1"]},
        {"applied": ["pr-1"]},
        {"applied": "dc-1"},
        {"applied": [f"dc-{n}" for n in range(1, 66)]},
        {"rung": 1},
        {"proposal_id": "pr-1"},
        {"session_expires_at": None},
        {"corroborations_sha256": CORROBORATIONS_SHA},
        {"skip_from_rung": 0, "justification_sha256": SHA},
    ):
        with pytest.raises(PayloadError):
            parse_payload(encode(release_data(**changes)))
    without = release_data()
    del without["applied"]
    for other in (
        without,
        extend_data(applied=["dc-1"]),
        extend_data(applied=None),  # another spelling of a payload without it
        raw(applied=["dc-1"]),
        raw(applied=None),
    ):
        with pytest.raises(PayloadError):
            parse_payload(encode(other))


def test_version_one_is_refused() -> None:
    # A v1 payload has no corroborations_sha256: the signer never saw the verdicts (ADR-012).
    old = raw(v=1)
    del old["corroborations_sha256"]
    for data in (old, raw(v=1), raw(v=3)):
        with pytest.raises(PayloadError):
            parse_payload(encode(data))


def test_an_approval_carries_the_hash_of_its_verdicts() -> None:
    assert parse_payload(encode(raw())).corroborations_sha256 == CORROBORATIONS_SHA
    for changes in ({"corroborations_sha256": None}, {"corroborations_sha256": "C" * 64}):
        with pytest.raises(PayloadError):
            parse_payload(encode(raw(**changes)))
    missing = raw()
    del missing["corroborations_sha256"]
    with pytest.raises(PayloadError):
        parse_payload(encode(missing))


def test_an_extension_has_no_verdicts_to_sign() -> None:
    with pytest.raises(PayloadError):
        parse_payload(encode(extend_data(corroborations_sha256=CORROBORATIONS_SHA)))


def test_skip_fields_are_both_null_or_both_set() -> None:
    parse_payload(encode(raw(skip_from_rung=1, justification_sha256=OTHER_SHA)))
    parse_payload(encode(raw()))
    for changes in (
        {"skip_from_rung": 1},
        {"justification_sha256": OTHER_SHA},
    ):
        with pytest.raises(PayloadError):
            parse_payload(encode(raw(**changes)))


def test_payload_is_immutable_and_strict() -> None:
    parsed = parse_payload(encode(raw()))
    with pytest.raises(ValidationError):
        parsed.rung = 4  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ApprovalPayload.model_validate({**raw(), "rung": "3"})


def test_payload_error_is_a_value_error() -> None:
    assert issubclass(PayloadError, ValueError)


# --- Scope.cluster and the proposal records ---


def test_scope_cluster_defaults_to_local() -> None:
    scope = Scope(namespace="agents", kind="Pod", name="suspect-0")
    assert scope.cluster == "local"
    old = Scope.model_validate({"namespace": "agents", "kind": "Pod", "name": "suspect-0"})
    assert old == scope
    assert Scope(cluster="prod-1", namespace="a", kind="Pod", name="b").cluster == "prod-1"
    for bad in ("", "Prod", "-x", "x" * 64, "a_b"):
        with pytest.raises(ValidationError):
            Scope(cluster=bad, namespace="a", kind="Pod", name="b")


def test_session_json_with_cluster_still_verifies(tmp_path: Path) -> None:
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    info = SessionInfo(
        session_id="hs-0123456789abcdef",
        scope=Scope(namespace="agents", kind="Pod", name="suspect-0"),
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="ana",
        created_at=now,
        expires_at=now + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )
    store = EvidenceStore(tmp_path, info, clock=ManualClock(now))
    store.append("sensor", "log", {"n": 1})
    manifest = store.seal()
    folder = tmp_path / info.session_id
    assert json.loads((folder / "session.json").read_bytes())["scope"]["cluster"] == "local"
    assert verify_evidence(folder, expected_manifest_sha256=manifest) == []


def test_m1a_session_json_without_cluster_loads_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    info = SessionInfo(
        session_id="hs-0123456789abcdef",
        scope=Scope(namespace="agents", kind="Pod", name="suspect-0"),
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="ana",
        created_at=now,
        expires_at=now + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )
    real_dump = SessionInfo.model_dump

    def m1a_dump(self: SessionInfo, **kwargs: Any) -> dict[str, Any]:
        data = real_dump(self, **kwargs)
        del data["scope"]["cluster"]  # what M1-A wrote
        return data

    monkeypatch.setattr(SessionInfo, "model_dump", m1a_dump)
    store = EvidenceStore(tmp_path, info, clock=ManualClock(now))
    store.append("sensor", "log", {"n": 1})
    manifest = store.seal()
    monkeypatch.undo()
    folder = tmp_path / info.session_id
    stored = json.loads((folder / "session.json").read_bytes())
    assert "cluster" not in stored["scope"]
    assert verify_evidence(folder, expected_manifest_sha256=manifest) == []
    assert SessionInfo.model_validate(stored).scope.cluster == "local"


def test_target_ref_and_proposal_record() -> None:
    ref = TargetRef(**target())
    record = ProposalRecord(
        proposal_id="pr-12",
        action="quarantine",
        rung=2,
        target=ref,
        evidence_refs=("events/000001",),
        skip_from_rung=None,
        justification_sha256=None,
    )
    assert record.target == ref
    with pytest.raises(ValidationError):
        record.rung = 3  # type: ignore[misc]
    for bad in ({"proposal_id": "p-1"}, {"rung": 5}, {"rung": -1}):
        args: dict[str, Any] = {
            "proposal_id": "pr-1",
            "action": "a",
            "rung": 1,
            "target": ref,
            "evidence_refs": (),
            "skip_from_rung": None,
            "justification_sha256": None,
            **bad,
        }
        with pytest.raises(ValidationError):
            ProposalRecord(**args)
    with pytest.raises(ValidationError):
        TargetRef(**{**target(), "uid": "NOPE!"})


def test_hunt_does_not_import_approval() -> None:
    source = Path(proposals.__file__).read_text(encoding="utf-8")
    assert "approval" not in source


# --- Regular expressions ---

HOSTILE = ["0", "a", "-", "0-", "pr-", "Z", "2026-01-02T", "\n", "a" * 70]


def new_patterns() -> list[Any]:
    found = []
    for module in (payload_module, proposals):
        for name, value in vars(module).items():
            if isinstance(value, re.Pattern):
                found.append(pytest.param(value, id=f"{module.__name__}.{name}"))
    return found


def test_there_are_patterns_to_check() -> None:
    assert len(new_patterns()) >= 3


@pytest.mark.parametrize("pattern", new_patterns())
def test_every_payload_pattern_takes_linear_time(pattern: re.Pattern[str]) -> None:
    for unit in HOSTILE:
        for _ in range(3):
            times = []
            for size in (10_000, 40_000):
                text = unit * (size // len(unit))
                began = time.perf_counter()
                pattern.match(text)
                times.append(time.perf_counter() - began)
            if times[1] < 0.05 or times[1] < 8 * times[0]:
                break
        else:
            pytest.fail(f"{unit!r} took {times} seconds")


def test_parse_does_not_mutate_input() -> None:
    data = encode(raw())
    original = copy.copy(data)
    parse_payload(data)
    assert data == original
