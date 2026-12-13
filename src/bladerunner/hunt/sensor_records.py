# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a hunt session records about its own sensors: ``record_unavailable`` and
``record_sensor_attached``.

``HuntSession`` inherits it; the module docstring of ``hunt.session`` describes what it does. It
reads the names of the session module (its helpers and the sensors' source and type) from that
module when it runs, so they are the ones the rest of the session sees.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING


class _SensorRecords:
    """How the session records its sensors' status. Mixed into ``HuntSession``."""

    if TYPE_CHECKING:  # what the session defines

        def _observe(
            self,
            source: str,
            type: str,
            payload: Mapping[str, object],
            *,
            sensor: str | None = None,
        ) -> str: ...

    def record_unavailable(self, sensor: str, reason: str, *, status: str = "UNAVAILABLE") -> str:
        """Record that a sensor gave no data (or, ``DEGRADED``, data with gaps), which is never the
        same as no activity. Any name is accepted, so that this is never lost."""
        if status not in ("UNAVAILABLE", "DEGRADED"):
            raise ValueError("status must be UNAVAILABLE or DEGRADED")
        recordable = _session._recordable
        payload = {"sensor": recordable(sensor), "status": status, "reason": recordable(reason)}
        return self._observe(_session._SENSORS, _session._SENSOR_STATUS, payload)

    def record_sensor_attached(self, sensor: str, target_container: str) -> str:
        """Record that the sensor ``sensor`` (a name) was attached and is AVAILABLE, sharing the
        process namespace of ``target_container`` (a name): a signed extension's fresh sensor."""
        if not _session._is_name(sensor) or not _session._is_name(target_container):
            raise ValueError(f"sensor and target_container must match {_session._NAME.pattern}")
        reason = f"attached target_container={target_container}"
        payload = {"sensor": sensor, "status": "AVAILABLE", "reason": reason}
        return self._observe(_session._SENSORS, _session._SENSOR_STATUS, payload)


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
