# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A hunt whose evidence is written by the real path: the sensor's lines go through the
controller's stream and ingest to the engine's session, and the reader reads them back."""

from __future__ import annotations

import contextlib
import functools
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from bladerunner.controller.ingest import SensorIngest
from bladerunner.hunt.detectors.reader import EvidenceReader, ReadEvent
from bladerunner.hunt.sensor_names import sensor_name
from bladerunner.k8s.sensor_stream import SensorStream
from tests.operator_rig import UID, OperatorRig
from tests.test_sensor_stream import _beat, _line


class Hunt:
    """``say`` and ``beat`` are lines of the pod sensor, in its order."""

    def __init__(self, rig: OperatorRig, ingest: SensorIngest, **ready: object) -> None:
        self.rig = rig
        self.session_id = rig.open_one()
        ingest.open(self.session_id)
        self.ready = rig.call(
            "session.sensors_ready",
            **{
                "session_id": self.session_id,
                "sensor": sensor_name(self.session_id),
                "target_container": "agent",
                "pod_uid": UID,
                **ready,
            },
        )
        name = sensor_name(self.session_id)
        self.stream = SensorStream(
            self.session_id,
            functools.partial(ingest.ingest, sensor=name),
            lambda sid, state, code: ingest.status(sid, name, state, code),
        )
        session = rig.sessions.session(self.session_id)
        assert session is not None
        self.session = session
        self.folder = rig.root / self.session_id
        self._reader: EvidenceReader | None = None
        self._seq = 0

    def say(self, kind: str, data: dict[str, Any]) -> str:
        self._seq += 1
        source = "sensors" if kind in ("heartbeat", "sensor_status") else "pod"
        return self.stream.feed(_line(self._seq, source, kind, data))

    def beat(self, **changes: Any) -> None:
        data = _beat(**{"scan_start": time.time(), **changes})
        assert self.say("heartbeat", data) == "heartbeat"

    def skip(self) -> None:
        """A line of the sensor that never came."""
        self._seq += 1

    def read(self) -> list[ReadEvent]:
        """The events stored since the last read, in the order of the chain."""
        if self._reader is None:
            self._reader = EvidenceReader(self.folder, head=lambda: self._head())
        return sorted(self._reader.read_new().events, key=lambda event: event.seq)

    def _head(self) -> tuple[int, str]:
        head: tuple[int, str] = self.session._recorder.chain_head()
        return head


@contextlib.contextmanager
def real_hunt(tmp_path: Path, rig: OperatorRig | None = None, **ready: object) -> Iterator[Hunt]:
    rig = rig or OperatorRig(tmp_path)
    ingest = SensorIngest(lambda op, args: rig.handlers[op](args))
    hunt = None
    try:
        hunt = Hunt(rig, ingest, **ready)
        yield hunt
    finally:
        for session_id in ingest.sessions():
            ingest.close(session_id)
        if hunt is not None:
            hunt.stream.close()
        rig.close()
