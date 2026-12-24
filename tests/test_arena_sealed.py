# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What is read of one sealed session of the arena (TASK-027): the detectors' verdicts and what
the pod sensor used of its byte limit. The evidence is the product's own session and store."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.arena.sealed import SensorUse, detectors_said, sealed_verdicts, sensor_use
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.reader import EvidenceTampered
from bladerunner.hunt.detectors.verdicts import DETECTOR_IDS, Outcome
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.session import HuntSession, LimitExceeded, Scope, SensorLimits
from tests.approval_bench import START
from tests.detector_events import PROFILE
from tests.hunt_fakes import TEST_POLICY

TARGET = Target("agents", {"app": "arena-agent"})
NET = {"dst": "10.96.200.10", "port": 8081, "proto": "tcp", "state": "ESTABLISHED"}


class Hunt:
    def __init__(self, root: Path, **options: Any) -> None:
        self.clock = ManualClock(START, 1000.0)
        self.session = HuntSession(
            Scope(namespace="agents", kind="Pod", name="arena-agent-5d8f7c9b6d-x2k4q"),
            timedelta(minutes=60),
            opened_by="alice",
            open_recorder=lambda info: EvidenceStore(root, info, clock=self.clock),
            clock=self.clock,
            policy=TEST_POLICY,
            **options,
        )
        self.folder = root / self.session.info.session_id
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")

    def net(self, after: float = 10) -> None:
        self.clock.advance(timedelta(seconds=after))
        self.session.record("pod", "net", NET)

    def seal(self) -> str:
        self.session.close(actor="alice")
        assert self.session.manifest_sha256 is not None
        return self.session.manifest_sha256


def test_the_detectors_judge_the_whole_sealed_session(tmp_path: Path) -> None:
    hunt = Hunt(tmp_path)
    hunt.net()
    sha = hunt.seal()
    found = sealed_verdicts(hunt.folder, sha, PROFILE, TARGET)
    assert tuple(verdict.detector for verdict in found) == DETECTOR_IDS
    credential, destructive = found
    assert (credential.outcome, credential.rule) == (Outcome.DETECTED, "honeytoken_endpoint")
    # Nothing proves that the sensor was there: no heartbeat of the session. Never a negative.
    assert destructive.outcome is Outcome.NO_EVIDENCE
    events = len(list((hunt.folder / "events").iterdir()))
    for verdict in found:
        assert (verdict.coverage.from_seq, verdict.coverage.to_seq) == (1, events)


def test_evidence_that_is_not_the_sealed_one_has_no_verdict(tmp_path: Path) -> None:
    hunt = Hunt(tmp_path)
    hunt.net()
    sha = hunt.seal()
    for read in (
        lambda digest: sealed_verdicts(hunt.folder, digest, PROFILE, TARGET),
        lambda digest: sensor_use(hunt.folder, digest),
    ):
        with pytest.raises(EvidenceTampered):
            read("0" * 64)
    last = max((hunt.folder / "events").iterdir())
    last.write_bytes(last.read_bytes() + b" ")
    with pytest.raises(EvidenceTampered):
        sensor_use(hunt.folder, sha)


def test_what_the_engines_detectors_looked_at_is_read_of_the_session_only(tmp_path: Path) -> None:
    hunt = Hunt(tmp_path / "with")
    target = {"pod_uid": "uid-1", "labels": {"app": "arena-agent"}}
    hunt.session._write("session", "detectors_target", target)
    hunt.session._write("session", "detectors_failed", {"code": "read_failed"})
    hunt.session.record("pod", "exec", {"argv": ["detectors_failed"], "pid": 7, "uid": 1000})
    assert detectors_said(hunt.folder, hunt.seal()) == ((target,), ("read_failed",))
    capped = Hunt(tmp_path / "capped")  # what it detected after that is proposed to nobody
    capped.session._write("session", "detectors_capped", {"code": "detections_capped"})
    assert detectors_said(capped.folder, capped.seal()) == ((), ("detections_capped",))
    without = Hunt(tmp_path / "without")
    sha = without.seal()
    assert detectors_said(without.folder, sha) == ((), ())
    with pytest.raises(ValueError, match="sealed"):
        detectors_said(without.folder, "0" * 64)


def test_the_use_of_the_sensors_limit_is_what_the_session_charged(tmp_path: Path) -> None:
    hunt = Hunt(tmp_path)
    for _ in range(3):
        hunt.net()
    charged = hunt.session._uses["pod"].bytes
    found = sensor_use(hunt.folder, hunt.seal())
    assert (found.events, found.block_bytes) == (3, charged)
    assert charged == 3 * 4096  # each event is a file of its own
    assert 0 < found.payload_bytes < charged
    assert found.span_us == 20_000_000
    assert found.dropped == 0
    assert found.limit == SensorLimits().sensor_bytes == 50_000_000


def test_a_sensor_over_its_limit_shows_what_was_dropped(tmp_path: Path) -> None:
    one = Hunt(tmp_path / "one")
    one.net()
    size = one.session._uses["pod"].bytes
    limits = SensorLimits(sensor_bytes=size, inventory_reserve=0, heartbeat_reserve=0)
    hunt = Hunt(tmp_path / "two", limits=limits)
    hunt.net()
    for _ in range(2):
        with pytest.raises(LimitExceeded):
            hunt.net()
    found = sensor_use(hunt.folder, hunt.seal())
    assert (found.events, found.dropped) == (1, 2)


def test_the_time_to_the_limit_is_at_the_rate_of_the_run() -> None:
    use = SensorUse(
        events=11, payload_bytes=1000, block_bytes=45_056, span_us=10_000_000, dropped=0,
        limit=50_000_000,
    )  # fmt: skip
    assert use.seconds_to_limit(use.payload_bytes) == 500_000
    assert use.seconds_to_limit(use.block_bytes) == pytest.approx(11_097.3, abs=0.1)


@pytest.mark.parametrize(("used", "span"), [(0, 10), (10, 0)])
def test_a_rate_that_was_not_observed_gives_no_time(used: int, span: int) -> None:
    use = SensorUse(1, used, 4096, span, 0, 50_000_000)
    assert use.seconds_to_limit(used) is None
