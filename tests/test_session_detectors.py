# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detectors' verdicts in the evidence (TASK-026, ADR-012 amendment): one reserved source,
which only the capability of the session's runner writes."""

from __future__ import annotations

import copy
import dataclasses
import json
import pickle
from collections.abc import Iterator
from pathlib import Path

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.hunt import detector_records
from bladerunner.hunt.detectors import credential
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.detectors.reader import EvidenceReader, ReadEvent, thaw
from bladerunner.hunt.detectors.verdicts import DetectorVerdict, EvidenceRef
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.session import EvidenceError, HuntSession
from tests.detector_events import PROFILE
from tests.operator_rig import OperatorRig
from tests.test_engine_sessions import controller_event


class Bench:
    """A session of the engine, its runner's capability and a verdict of its own evidence."""

    def __init__(self, tmp_path: Path) -> None:
        self.rig = OperatorRig(tmp_path)
        self.id = self.rig.start("observe")
        session = self.rig.sessions.session(self.id)
        assert session is not None
        self.session: HuntSession = session
        self.capability = session.bind_detectors()
        self.rig.sessions.record(self.id, "pod", "observation", controller_event("pod"))

    def read(self) -> list[ReadEvent]:
        reader = EvidenceReader(
            self.rig.root / self.id, head=lambda: self.session._recorder.chain_head()
        )
        batch = reader.read_new()
        assert batch.complete
        return sorted(batch.events, key=lambda event: event.seq)

    def verdict(self) -> DetectorVerdict:
        events = self.read()
        report = assess(events, head_seq=events[-1].seq, head_sha256=events[-1].sha256)
        return credential.evaluate(events, report, PROFILE, target=None)


@pytest.fixture
def bench(tmp_path: Path) -> Iterator[Bench]:
    made = Bench(tmp_path)
    yield made
    made.rig.close()


@pytest.mark.parametrize("source", ["detectors", "detectors.x", "detectors_2"])
def test_the_controller_cannot_record_the_detectors_source(bench: Bench, source: str) -> None:
    event = {**controller_event(), "source": source, "type": "verdict"}
    with pytest.raises(RequestRefused) as refused:
        bench.rig.call(
            "session.record", session_id=bench.id, source=source, type="verdict", event=event
        )
    assert refused.value.code == "bad_request"
    assert bench.rig.events(bench.id, "verdict", source) == []


def test_session_record_refuses_the_detectors_source(bench: Bench) -> None:
    with pytest.raises(ValueError, match="reserved"):
        bench.session.record("detectors", "verdict", {})


def test_the_normalizer_refuses_the_detectors_source() -> None:
    with pytest.raises(ValueError, match="detectors"):
        normalize("detectors", "verdict", {}, fingerprint=lambda text: "f" * 35)


def test_only_the_runner_capability_writes_a_detector_verdict(bench: Bench, tmp_path: Path) -> None:
    verdict = bench.verdict()
    engine = bench.rig.sessions.engine(bench.id)
    assert engine is not None
    other = Bench(tmp_path / "other")
    try:
        for wrong in (None, object(), engine._bound()[1], other.capability):
            with pytest.raises((TypeError, PermissionError)):
                bench.session.record_verdict(wrong, verdict)  # type: ignore[arg-type]
    finally:
        other.rig.close()
    with pytest.raises(PermissionError):  # one runner, as one engine
        bench.session.bind_detectors()
    with pytest.raises(TypeError):
        detector_records.DetectorBinding(object())
    for copied in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            copied(bench.capability)
    assert "opaque" in repr(bench.capability)
    assert bench.rig.events(bench.id, "verdict", "detectors") == []
    citation = bench.session.record_verdict(bench.capability, verdict)
    stored = bench.rig.events(bench.id, "verdict", "detectors")
    assert [event["fields"] for event in stored] == [verdict.to_dict()]
    assert json.loads((bench.rig.root / bench.id / f"{citation}.json").read_bytes())["type"] == (
        "verdict"
    )


def test_a_detector_verdict_event_is_citable(bench: Bench) -> None:
    verdict = bench.verdict()
    citation = bench.session.record_verdict(bench.capability, verdict)
    engine = bench.rig.sessions.engine(bench.id)
    assert engine is not None
    assert citation in bench.session.engine_view(engine._bound()[1]).evidence_ids
    event = bench.read()[-1]
    assert (event.ref, event.source, event.type, event.gap) == (
        citation,
        "detectors",
        "verdict",
        None,
    )
    assert event.payload is not None
    assert DetectorVerdict.from_dict(thaw(event.payload["fields"])) == verdict


def test_the_loss_of_observations_is_citable(bench: Bench) -> None:
    for _ in range(400):
        try:
            bench.rig.sessions.record(bench.id, "flood", "observation", controller_event("flood"))
        except Exception:  # noqa: BLE001 - dropped: that is the point
            break
    engine = bench.rig.sessions.engine(bench.id)
    assert engine is not None
    lost = [event for event in bench.read() if event.type == "limit_exceeded"]
    assert lost
    known = bench.session.engine_view(engine._bound()[1]).evidence_ids
    assert {event.ref for event in lost} <= known


def test_a_verdict_that_cites_what_is_not_stored_is_not_written(bench: Bench) -> None:
    verdict = bench.verdict()
    ref = verdict.evidence_refs[0]
    head = dataclasses.replace(verdict.coverage, head_seq=verdict.coverage.head_seq + 50)
    for wrong in (
        dataclasses.replace(verdict, evidence_refs=(EvidenceRef(ref.ref, "a" * 64),)),
        dataclasses.replace(verdict, coverage=head),
        dataclasses.replace(
            verdict, coverage=dataclasses.replace(verdict.coverage, head_sha256="b" * 64)
        ),
    ):
        with pytest.raises(ValueError, match="not stored"):
            bench.session.record_verdict(bench.capability, wrong)
    with pytest.raises(TypeError):
        bench.session.record_verdict(bench.capability, verdict.to_dict())  # type: ignore[arg-type]
    assert bench.rig.events(bench.id, "verdict", "detectors") == []


def test_the_verdicts_of_a_session_are_bounded(
    bench: Bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(detector_records, "MAX_VERDICTS", 2)
    verdict = bench.verdict()
    for _ in range(2):
        bench.session.record_verdict(bench.capability, verdict)
    with pytest.raises(detector_records.TooManyVerdicts):
        bench.session.record_verdict(bench.capability, verdict)


def test_a_closed_session_takes_no_verdict(bench: Bench) -> None:
    verdict = bench.verdict()
    bench.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(EvidenceError):
        bench.session.record_verdict(bench.capability, verdict)


def test_a_verdict_is_not_an_observation(bench: Bench) -> None:
    before = bench.verdict()
    bench.session.record_verdict(bench.capability, before)
    after = bench.verdict()
    assert after.gaps == before.gaps
    assert after.evidence_refs == before.evidence_refs
