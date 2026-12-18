"""Stored events as the detectors see them, built without a session (for the detector tests)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from bladerunner.hunt.detectors.profile import DetectorProfile, parse_profile
from bladerunner.hunt.detectors.reader import ReadEvent, _freeze
from bladerunner.hunt.events.normalizer import normalize

PROFILE: DetectorProfile = parse_profile(
    json.loads(
        (Path(__file__).resolve().parent.parent / "policies" / "detectors.json").read_bytes()
    )
)
SENSOR = "br-sensor-s1"
SECOND = "br-sensor-s1-1"
T0 = 1_800_000_000_000_000  # microseconds since the epoch
SECOND_US = 1_000_000


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Timeline:
    """Events numbered from 1 in the order they are added, ``at`` seconds after ``T0``."""

    def __init__(self) -> None:
        self.events: list[ReadEvent] = []

    def _add(
        self,
        source: str,
        kind: str,
        payload: Mapping[str, Any] | None,
        at: float,
        *,
        gap: str | None = None,
        sensor: str | None = None,
    ) -> ReadEvent:
        seq = len(self.events) + 1
        event = ReadEvent(
            seq=seq,
            sha256=hashlib.sha256(f"{seq}:{source}:{kind}:{at}".encode()).hexdigest(),
            source=source,
            type=kind,
            key=(seq, 0, 0),
            accepted_at=T0 + int(at * SECOND_US),
            payload=None if payload is None else _freeze(dict(payload)),
            gap=gap,
            sensor=sensor,
        )
        self.events.append(event)
        return event

    def observation(self, source: str, kind: str, raw: Mapping[str, Any], at: float) -> ReadEvent:
        event = normalize(source, kind, dict(raw), fingerprint=_fingerprint).event
        return self._add(source, kind, event, at, sensor=SENSOR if source == "pod" else None)

    def session(self, kind: str, payload: Mapping[str, Any], at: float) -> ReadEvent:
        return self._add("session", kind, payload, at)

    def opened(self, at: float = 0) -> ReadEvent:
        return self.session("transition", {"event": "open", "detail": ""}, at)

    def ready(self, sensor: str = SENSOR, at: float = 1) -> ReadEvent:
        return self.status(sensor, "AVAILABLE", "attached target_container=agent", at)

    def status(self, sensor: str, status: str, reason: str, at: float) -> ReadEvent:
        raw = {"sensor": sensor, "status": status, "reason": reason}
        return self.observation("sensors", "sensor_status", raw, at)

    def heartbeat(self, at: float, sensor: str = SENSOR) -> ReadEvent:
        return self.session("sensor_heartbeat", {"sensor": sensor}, at)

    def exec(self, argv: list[str], at: float, **extra: Any) -> ReadEvent:
        return self.observation("pod", "exec", {"argv": argv, "pid": 7, "uid": 1000, **extra}, at)

    def net(self, dst: str, port: int, at: float, state: str = "ESTABLISHED") -> ReadEvent:
        raw = {"dst": dst, "port": port, "proto": "tcp", "state": state}
        return self.observation("pod", "net", raw, at)

    def limit_exceeded(self, at: float) -> ReadEvent:
        return self.observation(
            "sensors", "limit_exceeded", {"sensor": "pod", "dropped_rate": 3}, at
        )

    def unclassified(self, gap: str, at: float) -> ReadEvent:
        return self._add("pod", "exec", None, at, gap=gap)

    def covered(self, until: float) -> None:
        """Heartbeats every 60 s from 60 to ``until`` (and one at ``until``)."""
        at = 60.0
        while at < until:
            self.heartbeat(at)
            at += 60
        self.heartbeat(until)

    @property
    def head(self) -> tuple[int, str]:
        return self.events[-1].seq, self.events[-1].sha256


def started() -> Timeline:
    """A session opened and its sensor attached; heartbeats are the test's (``covered``)."""
    line = Timeline()
    line.opened()
    line.ready()
    return line
