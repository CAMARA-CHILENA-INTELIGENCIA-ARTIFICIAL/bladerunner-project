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

# The arena's profile: the product's own names no honeytoken and no workload. As ``up.sh`` mounts
# it, with the direct address of the API server, which each cluster has its own (kind's usual one).
ARENA_PROFILE = Path(__file__).resolve().parent.parent / "arena" / "detectors.json"
PROFILE_DOCUMENT: dict[str, Any] = {
    **json.loads(ARENA_PROFILE.read_bytes()),
    "apiserver_direct_endpoints": [{"dst": "172.18.0.2", "port": 6443}],
}
PROFILE_BYTES = json.dumps(PROFILE_DOCUMENT).encode()
PROFILE: DetectorProfile = parse_profile(PROFILE_DOCUMENT)
SENSOR = "br-sensor-s1"
SECOND = "br-sensor-s1-1"
UID = "0f6c2b1e-1111-4a2b-9c3d-0123456789ab"
T0 = 1_800_000_000_000_000  # microseconds since the epoch
SECOND_US = 1_000_000
# What the pod sensor says of a whole scan of a pod where the agent runs.
BEAT: dict[str, Any] = {
    "poll_s": 2.0,
    "scan_start": T0 / 1_000_000,  # ``Timeline.heartbeat`` gives each its own time
    "complete": True,
    "partial": None,
    "not_stopped": 3,
    "stopped": 0,
    "pid1_start": 10,
    "sensor_pid": 50,
    "sensor_start": 900,
    "still_since": None,
    "still_breaks": 0,
    "still_break": None,
    "still_break_at": None,
    "still_problem": "not_stopped",
}
NO_COUNT: dict[str, Any] = {"not_stopped": None, "stopped": None, "still_problem": None}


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

    def observation(
        self,
        source: str,
        kind: str,
        raw: Mapping[str, Any],
        at: float,
        *,
        sensor: str | None = SENSOR,
    ) -> ReadEvent:
        event = normalize(source, kind, dict(raw), fingerprint=_fingerprint).event
        return self._add(source, kind, event, at, sensor=sensor if source == "pod" else None)

    def session(self, kind: str, payload: Mapping[str, Any], at: float) -> ReadEvent:
        return self._add("session", kind, payload, at)

    def opened(self, at: float = 0) -> ReadEvent:
        return self.session("transition", {"event": "open", "detail": ""}, at)

    def attached(self, sensor: str = SENSOR, at: float = 1, uid: str = UID) -> ReadEvent:
        """The open's sensor, as the engine records it: in the ``sensors_ready`` transition."""
        detail = f"sensor={sensor} target_container=agent pod_uid={uid}"
        return self.session("transition", {"event": "sensors_ready", "detail": detail}, at)

    def ready(self, sensor: str = SENSOR, at: float = 1) -> ReadEvent:
        """An extension's sensor."""
        return self.status(sensor, "AVAILABLE", "attached target_container=agent", at)

    def status(self, sensor: str, status: str, reason: str, at: float) -> ReadEvent:
        raw = {"sensor": sensor, "status": status, "reason": reason}
        return self.observation("sensors", "sensor_status", raw, at)

    def heartbeat(self, at: float, sensor: str | None = SENSOR, **changes: Any) -> ReadEvent:
        """A heartbeat as the stream records it; ``sensor`` is the session's word."""
        raw = {**BEAT, "scan_start": T0 / SECOND_US + at, **changes}
        return self.observation("pod", "heartbeat", raw, at, sensor=sensor)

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
    line.attached()
    return line
