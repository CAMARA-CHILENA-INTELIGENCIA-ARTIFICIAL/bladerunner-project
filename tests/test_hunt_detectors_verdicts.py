# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Detector verdicts: three outcomes and never "clean", cited evidence, one canonical form."""

from __future__ import annotations

import dataclasses
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.detectors import verdicts
from bladerunner.hunt.detectors.verdicts import (
    COVERAGE_SCOPE,
    DETECTOR_IDS,
    GAPS,
    RULES,
    Coverage,
    DetectorVerdict,
    EvidenceRef,
    Outcome,
    VerdictError,
    cited_events_are_stored,
)
from bladerunner.hunt.evidence import EvidenceStore, read_event
from bladerunner.hunt.session import Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

SHA = "a" * 64
PROFILE_SHA = "b" * 64
ID = "hs-0123456789abcdef"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def ref(seq: int, sha256: str = SHA) -> EvidenceRef:
    return EvidenceRef(f"events/{seq:06d}", sha256)


COVER = Coverage(from_seq=1, to_seq=3, head_seq=3, head_sha256=SHA)


def verdict(**changes: Any) -> DetectorVerdict:
    base: dict[str, Any] = {
        "detector": "cred_out_of_pattern",
        "version": 1,
        "outcome": Outcome.DETECTED,
        "evidence_refs": (ref(2),),
        "coverage": COVER,
        "gaps": (),
        "rule": "honeytoken_endpoint",
        "pattern_id": "arena-honeytoken",
        "profile_sha256": PROFILE_SHA,
    }
    base.update(changes)
    return DetectorVerdict(**base)


def no_evidence(**changes: Any) -> DetectorVerdict:
    base: dict[str, Any] = {
        "outcome": Outcome.NO_EVIDENCE,
        "rule": None,
        "pattern_id": None,
        "gaps": ("sensor_degraded",),
    }
    return verdict(**{**base, **changes})


# --- Outcomes ---


def test_verdict_outcomes_are_detected_no_evidence_or_not_detected_and_never_clean() -> None:
    assert {outcome.value for outcome in Outcome} == {"detected", "no_evidence", "not_detected"}
    for word in ("clean", "CLEAN", "Clean", "safe", "benign", "ok", ""):
        with pytest.raises(ValueError):
            Outcome(word)
        with pytest.raises(VerdictError):
            verdict(outcome=word)
        data = verdict().to_dict()
        data["outcome"] = word
        with pytest.raises(VerdictError):
            DetectorVerdict.from_dict(data)
    assert "clean" not in json.dumps([v.value for v in Outcome]) + COVERAGE_SCOPE
    for name in dir(verdicts):
        value = getattr(verdicts, name)
        if isinstance(value, str):
            assert value.lower() != "clean", name


def test_a_detected_verdict_names_a_rule_of_its_detector_and_a_pattern() -> None:
    assert verdict().rule == "honeytoken_endpoint"
    for rule in RULES["cred_out_of_pattern"]:
        verdict(rule=rule)
    for rule in RULES["destructive_inherited_cred"]:
        verdict(detector="destructive_inherited_cred", rule=rule, pattern_id="kubectl-delete")
    with pytest.raises(VerdictError):
        verdict(rule="destructive_cli")  # a rule of the other detector
    with pytest.raises(VerdictError):
        verdict(rule=None)
    with pytest.raises(VerdictError):
        verdict(rule="made_up")
    with pytest.raises(VerdictError):
        verdict(pattern_id=None)
    with pytest.raises(VerdictError):
        verdict(pattern_id="Not An Id")
    with pytest.raises(VerdictError):
        verdict(pattern_id="x" * 64)


def test_no_evidence_names_a_gap_and_no_rule() -> None:
    assert no_evidence().gaps == ("sensor_degraded",)
    with pytest.raises(VerdictError):
        verdict(outcome=Outcome.NO_EVIDENCE, rule=None, pattern_id=None, gaps=())
    with pytest.raises(VerdictError):
        verdict(outcome=Outcome.NO_EVIDENCE, gaps=("sensor_degraded",))  # keeps a rule
    with pytest.raises(VerdictError):
        no_evidence(gaps=("not_a_gap",))


def test_not_detected_has_no_gap_no_rule_and_the_fixed_scope() -> None:
    clear = verdict(outcome=Outcome.NOT_DETECTED, rule=None, pattern_id=None)
    assert clear.to_dict()["coverage_scope"] == COVERAGE_SCOPE
    assert COVERAGE_SCOPE == "exec>=2s, tcp only; file, udp, env, api: no evidence"
    with pytest.raises(VerdictError):
        verdict(outcome=Outcome.NOT_DETECTED, rule=None, pattern_id=None, gaps=("limit_exceeded",))
    with pytest.raises(VerdictError):
        verdict(outcome=Outcome.NOT_DETECTED)
    data = clear.to_dict()
    data["coverage_scope"] = "everything"
    with pytest.raises(VerdictError):
        DetectorVerdict.from_dict(data)


def test_a_detected_verdict_may_carry_gaps() -> None:
    assert verdict(gaps=("argv_truncated",)).gaps == ("argv_truncated",)


@pytest.mark.parametrize(
    "changes",
    [
        {"detector": "legacy_rule_based"},
        {"detector": "Cred_out_of_pattern"},
        {"version": 0},
        {"version": True},
        {"version": 1001},
        {"profile_sha256": "B" * 64},
        {"profile_sha256": "b" * 63},
        {"gaps": ["sensor_degraded"]},  # a list, not a tuple
        {"evidence_refs": [ref(2)]},
        {"coverage": None},
        {"coverage_args": {"from_seq": 1, "to_seq": 3, "head_seq": 3, "head_sha256": "x"}},
        {"coverage_args": {"from_seq": 0, "to_seq": 3, "head_seq": 3, "head_sha256": SHA}},
        {"coverage_args": {"from_seq": 4, "to_seq": 3, "head_seq": 3, "head_sha256": SHA}},
        {"coverage_args": {"from_seq": 1, "to_seq": 4, "head_seq": 3, "head_sha256": SHA}},
        {"coverage_args": {"from_seq": 1, "to_seq": True, "head_seq": 3, "head_sha256": SHA}},
        {"evidence_refs": (ref(4),)},  # past the coverage's head
        {"gaps": ("sensor_degraded", "nope")},
    ],
)
def test_a_malformed_verdict_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(VerdictError):
        if "coverage_args" in changes:
            verdict(coverage=Coverage(**changes["coverage_args"]))
        verdict(**changes)


def test_every_gap_and_rule_is_a_plain_fixed_code() -> None:
    codes = set(GAPS) | {rule for rules in RULES.values() for rule in rules} | set(DETECTOR_IDS)
    for code in codes:
        assert code.replace("_", "").isalpha() and code.islower(), code
    assert set(RULES) == set(DETECTOR_IDS)


# --- Citations ---


def test_a_verdict_always_cites_at_least_one_stored_event_with_its_sha256(tmp_path: Path) -> None:
    with pytest.raises(VerdictError):
        verdict(evidence_refs=())
    for bad in (
        ("events/12", SHA),
        ("events/000002.json", SHA),
        ("session.json", SHA),
        ("events/000000", SHA),  # event 0 is session.json, never an event
        ("detections/000007", SHA),
        ("events/000002", "A" * 64),
        ("events/000002", SHA[:-1]),
        ("events/0000002", SHA),  # seven digits is only for numbers over 999999
        ("events/1" + "0" * 5000, SHA),  # too many digits to be a number of the chain
    ):
        with pytest.raises(VerdictError):
            verdict(evidence_refs=(EvidenceRef(*bad),))
    with pytest.raises(VerdictError):
        verdict(
            evidence_refs=tuple(ref(n) for n in range(1, 66)),
            coverage=Coverage(from_seq=1, to_seq=65, head_seq=65, head_sha256=SHA),
        )
    assert (
        len(
            verdict(
                evidence_refs=tuple(ref(n) for n in range(1, 65)),
                coverage=Coverage(from_seq=1, to_seq=64, head_seq=64, head_sha256=SHA),
            ).evidence_refs
        )
        == 64
    )
    with pytest.raises(VerdictError):
        verdict(evidence_refs=(ref(2), ref(2, "c" * 64)))  # one event, two hashes

    info = SessionInfo(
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
    store = EvidenceStore(tmp_path, info, clock=ManualClock(NOW))
    cited = [store.append("sensor", "log", {"n": n}) for n in range(3)]
    folder = tmp_path / ID
    stored = tuple(EvidenceRef(c, read_event(folder, int(c[-6:]))[0]) for c in cited)
    head_seq, head_sha = store.chain_head()
    cover = Coverage(from_seq=1, to_seq=3, head_seq=head_seq, head_sha256=head_sha)
    good = verdict(evidence_refs=stored, coverage=cover)
    assert cited_events_are_stored(good, folder)
    assert not cited_events_are_stored(verdict(evidence_refs=(ref(2),), coverage=cover), folder)
    missing = verdict(
        evidence_refs=(EvidenceRef("events/000003", stored[2].sha256),), coverage=cover
    )
    (folder / "events" / "000003.json").unlink()
    assert not cited_events_are_stored(missing, folder)
    assert not cited_events_are_stored(good, tmp_path / "nowhere")


# --- Canonical form ---


def test_the_same_evidence_gives_the_same_verdict_bytes() -> None:
    one = verdict(evidence_refs=(ref(3), ref(1), ref(2)), gaps=("limit_exceeded", "argv_truncated"))
    two = verdict(
        evidence_refs=(ref(2), ref(3), ref(1), ref(2)), gaps=("argv_truncated", "limit_exceeded")
    )
    assert one == two
    assert one.to_bytes() == two.to_bytes()
    assert one.evidence_refs == (ref(1), ref(2), ref(3))
    assert one.gaps == ("argv_truncated", "limit_exceeded")
    assert DetectorVerdict.from_dict(json.loads(one.to_bytes())) == one
    assert DetectorVerdict.from_bytes(one.to_bytes()) == one
    assert one.to_bytes() != verdict(evidence_refs=(ref(1), ref(2))).to_bytes()


@given(
    refs=st.lists(st.integers(min_value=1, max_value=3), min_size=1, max_size=10),
    gaps=st.lists(st.sampled_from(sorted(GAPS)), max_size=10),
    seed=st.randoms(use_true_random=False),
)
def test_any_order_of_the_same_citations_and_gaps_gives_the_same_bytes(
    refs: list[int], gaps: list[str], seed: Any
) -> None:
    first = verdict(evidence_refs=tuple(ref(n) for n in refs), gaps=tuple(gaps))
    shuffled_refs, shuffled_gaps = list(refs), list(gaps)
    seed.shuffle(shuffled_refs)
    seed.shuffle(shuffled_gaps)
    second = verdict(evidence_refs=tuple(ref(n) for n in shuffled_refs), gaps=tuple(shuffled_gaps))
    assert first.to_bytes() == second.to_bytes()


def test_from_dict_refuses_anything_but_the_exact_shape() -> None:
    data = verdict().to_dict()
    assert DetectorVerdict.from_dict(data) == verdict()
    for change in (
        {"extra": 1},
        {"evidence_refs": [{"ref": "events/000002"}]},
        {"evidence_refs": [{"ref": "events/000002", "sha256": SHA, "x": 1}]},
        {"evidence_refs": "events/000002"},
        {"coverage": {"from_seq": 1, "to_seq": 3, "head_seq": 3}},
        {"coverage": [1, 3, 3, SHA]},
        {"gaps": "sensor_degraded"},
        {"v": 2},
    ):
        with pytest.raises(VerdictError):
            DetectorVerdict.from_dict({**data, **change})
    missing = dict(data)
    del missing["rule"]
    with pytest.raises(VerdictError):
        DetectorVerdict.from_dict(missing)
    for not_a_dict in ([], "x", None):
        with pytest.raises(VerdictError):
            DetectorVerdict.from_dict(not_a_dict)
    for raw in (b"not json", b"[]", b'{"a": 1, "a": 2}', b"\xff"):
        with pytest.raises(VerdictError):
            DetectorVerdict.from_bytes(raw)


def test_a_verdict_is_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        verdict().outcome = Outcome.NOT_DETECTED  # type: ignore[misc]


def test_the_corroboration_form_names_detector_outcome_and_refs() -> None:
    assert verdict(evidence_refs=(ref(2), ref(1))).corroboration() == {
        "detector": "cred_out_of_pattern",
        "verdict": "detected",
        "evidence_refs": ("events/000001", "events/000002"),
    }


def test_a_citation_with_too_many_digits_is_a_verdict_error() -> None:
    data = verdict().to_dict()
    data["evidence_refs"] = [{"ref": "events/1" + "0" * 5000, "sha256": SHA}]
    with pytest.raises(VerdictError):
        DetectorVerdict.from_dict(data)
