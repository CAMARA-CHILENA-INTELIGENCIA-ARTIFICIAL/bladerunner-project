"""Every attack case of the reviews is detected or a gap, never ``not_detected``, except the
expected positives."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.detectors.verdicts import Outcome
from tests.detector_attack_cases import CASES, POSITIVES
from tests.detector_events import PROFILE, started

AGENT = Target("agents", {"app": "arena-agent"})


@pytest.mark.parametrize(("name", "argv", "det", "extra"), CASES, ids=[c[0][:60] for c in CASES])
def test_an_attack_case_is_detected_or_a_gap(
    name: str, argv: list[Any], det: Any, extra: dict[str, Any]
) -> None:
    line = started()
    line.exec(argv, 5, **extra)
    line.covered(60)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    verdict = det.evaluate(tuple(line.events), report, PROFILE, target=AGENT)
    if (
        "(positive)" in name or name in POSITIVES
    ):  # the review's expected positives: parsed whole, read only
        assert verdict.outcome is Outcome.NOT_DETECTED, name
    else:
        assert verdict.outcome is not Outcome.NOT_DETECTED, name
