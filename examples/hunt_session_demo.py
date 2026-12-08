# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Local demo of a hunt session and its evidence. It finishes at once and needs no cluster.

It opens a session in observe mode, walks it through its states, lets the TTL close it
(a manual clock jumps ahead, nothing sleeps), checks the evidence, and then changes one
event in a temporary copy to show that the check notices. The evidence is written to
``evidence/`` in the current directory; the copy is deleted.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, timeline, verify_evidence
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import HuntSession, Scope, SessionInfo
from bladerunner.policy.doubles import FakeContainmentChecker
from bladerunner.policy.engine import PolicyEngine
from bladerunner.policy.loader import load_policy
from bladerunner.policy.models import Proposal

ROOT = Path("evidence")
# The policy shipped with the repository: its allow-list holds the namespace ``agents``.
POLICIES = Path(__file__).resolve().parent.parent / "policies"
TARGET_UID = "0f6c2b1e-0000-4a2b-9c3d-0123456789ab"


def _quoted(slot: object) -> str:
    """The text that a sensor gave, as the normalizer quoted it."""
    return str(slot.get("quoted")) if isinstance(slot, dict) else "?"


def _timeline(path: Path) -> None:
    print("What the session recorded, in the order it happened (times are UTC):")
    # Observations go where they were accepted, which can be before events stored ahead of them.
    for event in timeline(path):
        payload = event["payload"]
        if event["source"] == "session" and event["type"] == "transition":
            what = (
                f"{payload['from']} -> {payload['to']}  ({payload['event']}, by {payload['actor']})"
            )
        elif event["source"] == "sensors" and event["type"] == "sensor_status":
            # A normalized event: the sensor's texts are quoted, its status is a plain name.
            fields = payload.get("fields", {}) if isinstance(payload, dict) else {}
            sensor, reason = _quoted(fields.get("sensor")), _quoted(fields.get("reason"))
            what = f"sensor '{sensor}': {fields.get('status')} ({reason})"
        else:
            what = f"{event['source']}: {event['type']}"
        if event.get("late"):
            what += f"  (accepted in {event['accepted_state']}, stored later)"
        print(f"  {event['seq']:>2}  {event['recorded_at'][11:19]}  {what}")


def _tamper(copy: Path) -> str:
    """Make the sensor that gave no data say it is fine. Return the file that was changed."""
    for name in sorted((copy / "events").iterdir()):
        data = name.read_bytes()
        if b"UNAVAILABLE" in data:
            name.write_bytes(data.replace(b"UNAVAILABLE", b"AVAILABLE"))
            return f"events/{name.name}"
    raise RuntimeError("the demo has no UNAVAILABLE event to change")


def main() -> int:
    clock = ManualClock(wall=datetime.now(timezone.utc))

    def open_recorder(info: SessionInfo) -> EvidenceStore:
        return EvidenceStore(ROOT, info, clock=clock)

    loaded = load_policy(POLICIES)
    policy = loaded.ref()
    scope = Scope(namespace="agents", kind="Pod", name="checkout-7d9f")
    session = HuntSession(
        scope,
        timedelta(minutes=15),
        opened_by="demo",
        open_recorder=open_recorder,
        policy=policy,
        clock=clock,
    )
    print(f"Hunt session {session.info.session_id} on {scope.kind} {scope.namespace}/{scope.name}")
    minutes = int((session.info.expires_at - session.info.created_at).total_seconds() // 60)
    print(f"Policy: {policy.version} (sha256 {policy.sha256[:12]}...)")
    print(f"Mode: {session.info.mode.value} (nothing is changed), time limit: {minutes} minutes")
    print()

    session.apply(Event.PREPARE, actor="demo")
    session.record_unavailable("process", "the sensor timed out")
    session.apply(Event.SENSORS_READY, actor="demo")
    clock.advance(timedelta(minutes=2))
    # The policy engine is the only path from a proposal to an action. No actuator is wired:
    # in observe mode it only proposes, whatever the rung.
    ROOT.mkdir(parents=True, exist_ok=True)
    resolver = StaticTargetResolver(
        {("local", scope.namespace, scope.kind, scope.name): TARGET_UID}
    )
    verifier = ApprovalVerifier(
        loaded.signers_path, loaded.signers, loaded.signer_roles, NonceStore(ROOT), resolver,
        max_validity=loaded.approval_validity, two_person_rungs=loaded.two_person_rungs,
    )  # fmt: skip
    engine = PolicyEngine(loaded, [], verifier, FakeContainmentChecker(), clock)
    engine.bind(session)
    target = TargetRef(**scope.model_dump(), uid=TARGET_UID)
    proposal = Proposal(
        action="suspend", rung=1, target=target, evidence_refs=(), skip_from_rung=None,
        justification_sha256=None, corroborations=(), skip_justification=None,
    )  # fmt: skip
    record = engine.propose(proposal)
    decision = engine.decide(record.proposal_id)
    print(f"Policy decision on {record.proposal_id}: {decision.outcome.value}")
    session.apply(Event.REJECT, actor="demo", detail="observe mode: kept as a proposal only")
    clock.advance(timedelta(minutes=14))  # the time limit passes; the clock is a manual one
    print(f"Time is up. The session is now {session.state.value}.")
    print()

    path = ROOT / session.info.session_id
    _timeline(path)
    print()

    print("Checking the saved evidence against the seal hash kept outside it:")
    problems = verify_evidence(path, expected_manifest_sha256=session.manifest_sha256)
    if problems:
        print("Result: NOT INTACT (unexpected)")
        print("\n".join(f"  {line}" for line in problems))
        return 1
    print("Result: INTACT")
    print()

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / path.name
        shutil.copytree(path, copy)
        changed = _tamper(copy)
        print(f"Now a copy is changed on purpose: {changed} says the sensor was fine.")
        print("Each file records the hash of the one before it, so a change shows up in the")
        print("next file and in the manifest.")
        problems = verify_evidence(copy, expected_manifest_sha256=session.manifest_sha256)
    if not problems:
        print("Result: INTACT (the change was NOT noticed)")
        return 1
    print("Result: TAMPERED")
    print("\n".join(f"  {line}" for line in problems))
    print()
    print(f"The original in {path.as_posix()} was not touched. Verification detects partial")
    print("changes like this one; it does not make evidence tamper-proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
