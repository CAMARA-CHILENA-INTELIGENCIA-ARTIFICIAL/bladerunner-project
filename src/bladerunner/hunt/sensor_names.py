# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The names of a hunt session's pod sensors (TASK-014): ``br-sensor-<session>`` for the sensor
attached at the open and ``br-sensor-<session>-<n>`` for the sensor of its n-th signed extension
(``n`` from 1 to ``MAX_EXTENSIONS``).

Pure names, with no Kubernetes code: the engine checks the names the controller sends
(``engine.sessions``) and holds no API credentials, so it imports this module, never
``bladerunner.k8s``. ``k8s.ephemeral`` builds its patches with the same names.
"""

from __future__ import annotations

import re
from typing import Final

from bladerunner.hunt.session import MAX_EXTENSIONS

SENSOR_PREFIX: Final = "br-sensor-"
MAX_GENERATION: Final = MAX_EXTENSIONS  # br-sensor-<session>-<n>: one sensor per extension
_SENSOR_NAME: Final = re.compile(r"^br-sensor-(hs-[0-9a-f]{16})(?:-([1-9][0-9]*))?$")


def check_generation(generation: object) -> int:
    """``generation`` if it is a sensor's (0 to ``MAX_GENERATION``), else ``ValueError``."""
    if type(generation) is not int or not 0 <= generation <= MAX_GENERATION:
        raise ValueError(f"a sensor's generation is 0 to {MAX_GENERATION}")
    return generation


def sensor_name(session_id: str, generation: int = 0) -> str:
    """``br-sensor-<session>`` (the open's sensor, ``generation`` 0) or ``-<n>`` (the n-th
    extension's); ``ValueError`` past ``MAX_GENERATION``."""
    suffix = f"-{generation}" if check_generation(generation) else ""
    return SENSOR_PREFIX + session_id + suffix


def parse_sensor_name(name: object) -> tuple[str, int] | None:
    """The session and the generation a sensor's name says, or None for any other name."""
    match = _SENSOR_NAME.fullmatch(name) if isinstance(name, str) else None
    if match is None:
        return None
    generation = int(match[2]) if match[2] is not None else 0
    if match[2] is not None and not 1 <= generation <= MAX_GENERATION:
        return None
    return match[1], generation
