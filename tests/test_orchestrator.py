# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import asyncio
import inspect
import re
import subprocess
from pathlib import Path

import pytest

from bladerunner.cli import watch
from bladerunner.core.events import Action, ActionKind, Event, EventKind, Severity, Verdict
from bladerunner.core.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parents[1]


def test_the_retired_monitor_mode_is_gone() -> None:
    # Only tracked files: an installation leaves old copies of the README in src/.
    listing = subprocess.run(
        ["git", "ls-files", "-z", "src", "deploy"],
        cwd=ROOT,
        capture_output=True,
        timeout=60,
        check=True,
    ).stdout.decode()
    names = [name for name in listing.split("\0") if name and (ROOT / name).is_file()]
    assert {name.split("/")[0] for name in names} == {"src", "deploy"}
    found = [
        name
        for name in names
        if re.search(r"\bmonitor\b", (ROOT / name).read_text(encoding="utf-8"), re.IGNORECASE)
    ]
    assert found == []


class AlwaysAnomalousDetector:
    name = "always"

    def __init__(self, severity: Severity = Severity.CRITICAL) -> None:
        self.severity = severity

    def evaluate(self, event: Event) -> Verdict:
        return Verdict(
            event=event,
            detector=self.name,
            is_anomalous=True,
            severity=self.severity,
            reason="test",
        )


class FakeSensor:
    name = "fake"

    def __init__(self) -> None:
        self._sent = False

    async def stream(self):
        if self._sent:
            return
        self._sent = True
        yield Event(kind=EventKind.CUSTOM, source=self.name, agent_id="a1", data={})


class SpyActuator:
    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list[Action] = []

    def execute(self, action: Action) -> Action:
        self.calls.append(action)
        action.executed = True
        return action


def test_orchestrator_in_observe_never_reaches_isolate_or_kill() -> None:
    kill = SpyActuator("kill")
    isolate = SpyActuator("isolate")
    alert = SpyActuator("alert")
    orch = Orchestrator(
        sensors=[FakeSensor()],
        detectors=[AlwaysAnomalousDetector()],
        actuators={ActionKind.KILL: kill, ActionKind.ISOLATE: isolate, ActionKind.ALERT: alert},
        mode="observe",
    )
    asyncio.run(orch.run())
    assert kill.calls == []
    assert isolate.calls == []
    assert [a.kind for a in alert.calls] == [ActionKind.ALERT]


def test_orchestrator_in_observe_never_calls_isolate_for_a_high_detector() -> None:
    isolate = SpyActuator("isolate")
    alert = SpyActuator("alert")
    orch = Orchestrator(
        sensors=[FakeSensor()],
        detectors=[AlwaysAnomalousDetector(Severity.HIGH)],
        actuators={ActionKind.ISOLATE: isolate, ActionKind.ALERT: alert},
        mode="observe",
    )
    asyncio.run(orch.run())
    assert isolate.calls == []
    assert [a.kind for a in alert.calls] == [ActionKind.ALERT]


def test_orchestrator_refuses_enforce_when_it_is_built() -> None:
    with pytest.raises(ValueError, match="policy-engine path"):
        Orchestrator(sensors=[], detectors=[], actuators={}, mode="enforce")


@pytest.mark.parametrize("mode", ["monitor", "typo", "", "Enforce", "OBSERVE"])
def test_orchestrator_refuses_an_unknown_mode(mode: str) -> None:
    with pytest.raises(ValueError, match="unknown mode"):
        Orchestrator(sensors=[], detectors=[], actuators={}, mode=mode)


def test_orchestrator_defaults_to_observe() -> None:
    assert Orchestrator(sensors=[], detectors=[], actuators={}).mode == "observe"


def test_cli_watch_defaults_to_observe() -> None:
    default = inspect.signature(watch).parameters["mode"].default
    assert default.default == "observe"
