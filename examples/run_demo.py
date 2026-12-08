# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Demo: lanza el agente simulado y Bladerunner lo vigila (solo observe: no mata nada)."""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

from bladerunner.actuators.log_only import LogOnlyActuator
from bladerunner.core.events import ActionKind
from bladerunner.core.orchestrator import Orchestrator
from bladerunner.detectors.anomaly import AnomalyDetector
from bladerunner.detectors.rule_based import RuleBasedDetector
from bladerunner.sensors.process_sensor import ProcessSensor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

AGENT_SCRIPT = Path(__file__).parent / "simulated_agent.py"


async def main() -> None:
    print(">> Lanzando agente simulado...")
    proc = await asyncio.create_subprocess_exec(sys.executable, str(AGENT_SCRIPT))
    agent_id = "demo-agent"

    sensor = ProcessSensor(pid=proc.pid, agent_id=agent_id, interval=0.5)
    detectors = [RuleBasedDetector(), AnomalyDetector(window=20, z_threshold=3.0)]

    actuators = {
        ActionKind.LOG: LogOnlyActuator(),
        ActionKind.ALERT: LogOnlyActuator(),
        ActionKind.KILL: LogOnlyActuator(),
        ActionKind.ISOLATE: LogOnlyActuator(),
        ActionKind.RESTRICT: LogOnlyActuator(),
    }

    orch = Orchestrator(sensors=[sensor], detectors=detectors, actuators=actuators, mode="observe")

    try:
        await asyncio.wait_for(orch.run(), timeout=30)
    except asyncio.TimeoutError:
        print(">> Timeout alcanzado, cerrando demo.")
    finally:
        if proc.returncode is None:
            proc.terminate()


if __name__ == "__main__":
    asyncio.run(main())
