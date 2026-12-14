# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property: a window after an UNAVAILABLE and before a later attach is never covered."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bladerunner.hunt.events.windows import evidence_windows
from tests.test_events_windows import Evidence

_STEP = st.sampled_from(["exec", "down", "degraded", "up"])


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(steps=st.lists(_STEP, min_size=1, max_size=12))
def test_a_window_after_an_unavailable_without_a_new_attach_is_never_covered(
    steps: list[str],
) -> None:
    with tempfile.TemporaryDirectory() as folder:
        ev = Evidence(Path(folder))
        for at, step in enumerate(steps):
            if step == "exec":
                ev.exec(at=at)
            else:
                status = {"down": "UNAVAILABLE", "degraded": "DEGRADED", "up": "AVAILABLE"}[step]
                ev.observe(
                    "sensors", "sensor_status", {"sensor": "br-sensor-s", "status": status}, at=at
                )
        result = evidence_windows(ev.path, max_events=2)
        # Replay the order: the state after each event decides what a later window must list.
        down = False
        index = 0
        for window in result:
            cited = len(window.events)
            if down:
                assert "br-sensor-s" in window.sensors_unavailable
            for step in steps[index : index + cited]:
                down = step == "down" or (down and step != "up")
            index += cited
