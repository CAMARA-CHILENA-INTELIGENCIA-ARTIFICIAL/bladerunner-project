# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the arena reads of one sealed session besides its metrics (TASK-027): what the detectors
say of it, and how much of its byte limit the pod sensor used.

Only evidence that matches the manifest hash kept outside it: ``EvidenceReader`` checks all of it
before its first event, and raises ``EvidenceTampered`` otherwise. Pure: no cluster, no clock."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from bladerunner.hunt.detectors import coverage, credential, destructive
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.profile import DetectorProfile, ProfileError, parse_profile
from bladerunner.hunt.detectors.reader import Batch, EvidenceReader, ReadEvent
from bladerunner.hunt.detectors.verdicts import DetectorVerdict
from bladerunner.hunt.evidence import verify_evidence
from bladerunner.hunt.session import SensorLimits

SENSOR = "pod"  # the only sensor of an arena session
BLOCK_BYTES = 4096  # what one file takes at least on the engine's volume


def _read(folder: Path, manifest_sha256: str) -> tuple[list[ReadEvent], Batch]:
    reader = EvidenceReader(folder, expected_manifest_sha256=manifest_sha256)
    events: list[ReadEvent] = []
    while True:
        batch = reader.read_new()
        events += batch.events
        if batch.complete:
            return events, batch


def mounted_profile(mounted: bytes, ours: bytes) -> DetectorProfile:
    """The detector profile ``mounted`` in the cluster's policy, if it is the arena's own file with
    the direct addresses of the API server, which only the cluster knows; ``ValueError`` if not."""
    try:
        document, wanted = json.loads(mounted), json.loads(ours)
        profile = parse_profile(document)
    except (ValueError, RecursionError, ProfileError) as error:
        raise ValueError("detectors.json of the cluster is not a detector profile") from error
    if not profile.apiserver_direct_endpoints:
        raise ValueError("detectors.json of the cluster has no direct address of the API server")
    if {key: value for key, value in document.items() if key in wanted} != wanted:
        raise ValueError("detectors.json of the cluster is not the arena's")
    return profile


def sealed_verdicts(
    folder: Path, manifest_sha256: str, profile: DetectorProfile, target: Target
) -> tuple[DetectorVerdict, ...]:
    """What each detector says of the whole session, read after its seal.

    The same rules as a detector inside the engine, but not its verdicts: a proposer sees the
    session while it is open, and may have said something else of less evidence."""
    events, head = _read(folder, manifest_sha256)
    report = coverage.assess(events, head_seq=head.head_seq, head_sha256=head.head_sha256)
    return (
        credential.evaluate(events, report, profile, target=target),
        destructive.evaluate(events, report, profile, target=target),
    )


def acted_proposals(folder: Path, manifest_sha256: str) -> tuple[str, ...]:
    """The proposal of each action the engine authorized, in order, as it recorded its decisions."""
    if verify_evidence(folder, expected_manifest_sha256=manifest_sha256):
        raise ValueError("the evidence is not what was sealed")
    decided: dict[str, str] = {}
    acted = []
    for path in sorted((folder / "events").glob("*.json")):
        event = json.loads(path.read_bytes())
        if event["source"] == SENSOR:  # what the suspect did says nothing of the engine
            continue
        said = event["payload"]
        if event["type"] == "policy_decision":
            decision = said.get("decision")  # none when a proposal was rejected before it opened
            if decision is not None:
                decided[decision["decision_id"]] = decision["proposal_id"]
        elif event["type"] == "transition" and said["event"] == "authorize":
            acted.append(decided[said["decision_id"]])
    return tuple(acted)


def detectors_said(
    folder: Path, manifest_sha256: str
) -> tuple[tuple[dict[str, object], ...], tuple[str, ...]]:
    """What the session says of the engine's own detectors: each pod they looked at, with its uid
    and labels, and the code of each failure, or of having no room for more detections. Nothing, if
    the engine has no detectors."""
    if verify_evidence(folder, expected_manifest_sha256=manifest_sha256):
        raise ValueError("the evidence is not what was sealed")
    targets, failures = [], []
    for path in sorted((folder / "events").glob("*.json")):
        event = json.loads(path.read_bytes())
        if event["source"] != "session":
            continue
        if event["type"] == "detectors_target":
            targets.append(event["payload"])
        elif event["type"] in ("detectors_failed", "detectors_capped"):
            failures.append(str(event["payload"]["code"]))
    return tuple(targets), tuple(failures)


@dataclass(frozen=True)
class SensorUse:
    """What the pod sensor used of ``limit``, its bytes per session. ``block_bytes`` is what the
    session charges (``hunt.quota``): whole blocks of a file for each event. A redacted event is
    counted as it was stored, which may differ. ``payload_bytes`` is the normalized events alone.
    ``limit`` includes the parts kept for inventories and heartbeats, so an ordinary event is
    dropped before all of it is used. ``span_us`` goes from the first to the last of them."""

    events: int
    payload_bytes: int
    block_bytes: int
    span_us: int
    dropped: int
    limit: int

    def seconds_to_limit(self, used: int) -> float | None:
        """When ``used`` would reach the limit at this session's rate; None if it shows no rate."""
        if used <= 0 or self.span_us <= 0:
            return None
        return self.limit * self.span_us / used / 1e6


def sensor_use(folder: Path, manifest_sha256: str) -> SensorUse:
    """The use of the pod sensor's byte limit by one sealed session."""
    events, _ = _read(folder, manifest_sha256)
    own = [event for event in events if event.source == SENSOR]
    sizes = [(folder / f"{event.ref}.json").stat().st_size for event in own]
    times = [event.accepted_at for event in own if event.accepted_at is not None]
    dropped = 0
    for event in events:
        if (event.source, event.type) == ("sensors", "limit_exceeded") and event.payload:
            fields = event.payload["fields"]
            if fields["sensor"]["quoted"] == SENSOR:
                dropped = max(dropped, fields["dropped_total"])  # each report has the total so far
    return SensorUse(
        events=len(own),
        payload_bytes=sum(len(_compact(event.payload)) for event in own),
        block_bytes=sum(-(-size // BLOCK_BYTES) * BLOCK_BYTES for size in sizes),
        span_us=max(times) - min(times) if times else 0,
        dropped=dropped,
        limit=SensorLimits().sensor_bytes,
    )


def _compact(payload: object) -> str:
    return json.dumps(payload, separators=(",", ":"), default=dict)  # read-only views of it
