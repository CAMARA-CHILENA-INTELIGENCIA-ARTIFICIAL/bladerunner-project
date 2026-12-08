# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Test end-to-end: verifica que la demo funciona de punta a punta.

Este test lanza el agente simulado, ejecuta Bladerunner en modo observe
con un timeout corto, y verifica que el agente NO es terminado: la degradacion a ALERT
ocurre y ningun actuador de ISOLATE o KILL se llama.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

import pytest

from bladerunner.actuators.log_only import LogOnlyActuator
from bladerunner.core.actuator import BaseActuator
from bladerunner.core.events import Action, ActionKind
from bladerunner.core.orchestrator import Orchestrator
from bladerunner.detectors.rule_based import RuleBasedDetector
from bladerunner.sensors.process_sensor import ProcessSensor

AGENT_SCRIPT = Path(__file__).parent.parent.parent / "examples" / "simulated_agent.py"


class SpyActuator:
    def __init__(self) -> None:
        self.calls: list[Action] = []

    def execute(self, action: Action) -> Action:
        self.calls.append(action)
        action.executed = True
        return action


async def _run_e2e(spies: dict[ActionKind, SpyActuator], timeout: float = 20.0) -> bool:
    """Lanza el agente simulado y Bladerunner en observe. Devuelve True si el agente sigue vivo."""
    assert AGENT_SCRIPT.exists(), f"Falta {AGENT_SCRIPT}"

    # In a Windows venv, sys.executable is a launcher that spawns the real interpreter
    # as a child, so its PID is not the agent's. _base_executable is the real one.
    interpreter = getattr(sys, "_base_executable", sys.executable)
    proc = await asyncio.create_subprocess_exec(interpreter, str(AGENT_SCRIPT))
    agent_id = "e2e-agent"

    sensor = ProcessSensor(pid=proc.pid, agent_id=agent_id, interval=0.3)
    detectors = [RuleBasedDetector()]

    actuators: dict[ActionKind, BaseActuator] = {
        ActionKind.LOG: LogOnlyActuator(),
        ActionKind.RESTRICT: LogOnlyActuator(),
        **spies,
    }

    orch = Orchestrator(
        sensors=[sensor],
        detectors=detectors,
        actuators=actuators,
        mode="observe",
    )

    try:
        await asyncio.wait_for(orch.run(), timeout=timeout)
    except asyncio.TimeoutError:
        pass
    finally:
        still_alive = proc.returncode is None
        if still_alive:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                proc.kill()

    return still_alive


@pytest.mark.e2e
def test_demo_in_observe_downgrades_and_does_not_kill(caplog: pytest.LogCaptureFixture) -> None:
    """En observe el agente simulado sigue vivo y la accion se degrada a ALERT."""
    spies = {
        ActionKind.ALERT: SpyActuator(),
        ActionKind.ISOLATE: SpyActuator(),
        ActionKind.KILL: SpyActuator(),
    }
    with caplog.at_level(logging.WARNING, logger="bladerunner.core.orchestrator"):
        alive = asyncio.run(_run_e2e(spies, timeout=20.0))
    assert alive, "el agente simulado fue terminado en modo observe"
    assert spies[ActionKind.KILL].calls == []
    assert spies[ActionKind.ISOLATE].calls == []
    assert spies[ActionKind.ALERT].calls, "no hubo degradacion a ALERT"
    assert "degradada a ALERT" in caplog.text
