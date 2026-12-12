# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Local demo of the policy engine and a signed approval. It needs no cluster and no network.

A session in ``enforce`` mode climbs the containment ladder. Rungs 1 (suspend) and 2 (isolate the
network) run by policy. Rung 3 (revoke access) is irreversible: the engine only proposes it, refuses
it without a signature, and runs it after a person signs it with ``bladerunner approve``, which
reads the session's evidence and shows the verdicts the proposer cites before signing them. The
same signature cannot be used twice. Then the evidence is sealed and checked, and a copy that was
changed on purpose is caught.

Every actuator is a spy that records the call and does nothing else. The operator key is made
by ``ssh-keygen`` in a temporary folder, together with a copy of the shipped policy that trusts it,
and all of it is deleted at the end. The shipped ``policies/`` is not changed.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - runs ssh-keygen and this repository's own CLI, fixed argv
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, NoReturn

from bladerunner.approval import sshsig
from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, timeline, verify_evidence
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest, TargetRef
from bladerunner.hunt.session import HuntSession, Mode, Scope, SessionInfo
from bladerunner.policy.doubles import FakeContainmentChecker, SpyActuator, make_spies
from bladerunner.policy.engine import DecisionRefused, PolicyEngine
from bladerunner.policy.loader import load_policy
from bladerunner.policy.models import ActionName, Outcome, Proposal, Rung, Verdict

POLICIES = Path(__file__).resolve().parent.parent / "policies"
TARGET_UID = "0f6c2b1e-0000-4a2b-9c3d-0123456789ab"
SIGNER = "demo@security"
ACTIONS = {1: "suspend", 2: "isolate_network", 3: "revoke_access"}


def _fail(message: str) -> NoReturn:
    print(f"FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def _expect(condition: bool, message: str) -> None:
    """The demo never prints a success line for something it did not check."""
    if not condition:
        _fail(message)


def _make_key(folder: Path) -> Path:
    """An ed25519 key without a passphrase, made by the real ssh-keygen."""
    keygen = sshsig.configured_path()  # the fixed, checked path: never PATH
    if keygen is None or not sshsig.tool_trusted():
        _fail(
            f"ssh-keygen at {keygen} is missing, not trusted or older than OpenSSH 8.2; the demo"
            " needs it to make an operator key"
        )
    key = folder / "operator_key"
    done = subprocess.run(  # nosec B603 - fixed argv, no shell
        [keygen, "-q", "-t", "ed25519", "-N", "", "-C", SIGNER, "-f", str(key)],
        capture_output=True,
        check=False,
        timeout=60,
    )
    if done.returncode != 0:
        _fail(f"ssh-keygen could not make the demo key (exit {done.returncode})")
    return key


def _trusting_policy(folder: Path, key: Path) -> Path:
    """A copy of the shipped policy whose only signer is the demo key."""
    copy = folder / "policies"
    shutil.copytree(POLICIES, copy)
    kind, material = key.with_name(key.name + ".pub").read_text(encoding="ascii").split()[:2]
    line = f'{SIGNER} namespaces="{sshsig.NAMESPACE}" {kind} {material}\n'
    (copy / "allowed_signers").write_text(line, encoding="ascii")
    return copy


def _sign(request: bytes, key: Path, folder: Path, evidence: Path) -> bytes:
    """The real ``bladerunner approve`` command signs the request, as an operator would. It reads
    the session's ``evidence`` to show the verdicts that it signs."""
    path = folder / "request.json"
    path.write_bytes(request)
    argv = [
        sys.executable,
        "-m",
        "bladerunner.cli",
        "approve",
        str(path),
        "--key",
        str(key),
        "--yes",
    ]
    done = subprocess.run(  # nosec B603 - fixed argv, this interpreter, no shell
        [*argv, "--evidence", str(evidence)],
        capture_output=True,
        check=False,
        timeout=120,
    )
    if done.returncode != 0:
        _fail(f"bladerunner approve failed: {done.stderr.decode('utf-8', 'replace').strip()}")
    print("  what the operator saw before signing:")
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        if not line.startswith("signature written"):
            print(f"    {line}")
    return path.with_name(path.name + ".sig").read_bytes()


def _tamper(copy: Path) -> str:
    """Change the first event of the copy that names a rung. Return the file that was changed."""
    for name in sorted((copy / "events").iterdir()):
        data = name.read_bytes()
        if b"revoke_access" in data:
            name.write_bytes(data.replace(b"revoke_access", b"observe_only"))
            return f"events/{name.name}"
    raise RuntimeError("the demo has no revoke_access event to change")


def _climb(
    engine: PolicyEngine,
    session: HuntSession,
    spies: dict[ActionName, SpyActuator],
    proposal: Proposal,
) -> None:
    """Rungs 1 and 2: propose, decide, execute, verify, and go on hunting."""
    rung = proposal.rung
    record = engine.propose(proposal)
    decision = engine.decide(record.proposal_id)
    _expect(decision.outcome is Outcome.EXECUTE, f"rung {rung} was not left to execute")
    _expect(not decision.requires_signature, f"rung {rung} asked for a signature")
    result = engine.execute(decision)
    _expect(result.ok, f"rung {rung} did not run")
    calls = spies[ActionName(proposal.action)].calls
    _expect([method for method, _ in calls] == ["apply"], f"rung {rung} spy has no single apply")
    check = engine.verify(decision)
    _expect(check.held, f"rung {rung} containment did not hold")
    _expect(engine.continue_hunt(decision) is State.OBSERVING, "the hunt did not go on")
    _expect(session.state is State.OBSERVING, "the session is not observing")
    print(
        f"rung {rung} executed: {proposal.action} on {proposal.target.name} (spy), held, hunting on"
    )


def _session_events(path: Path, event_type: str) -> list[dict[str, Any]]:
    """The payloads of the session's own events of one type (a sensor cannot write these)."""
    return [
        e["payload"] for e in timeline(path) if e["source"] == "session" and e["type"] == event_type
    ]


def _refused(call: Callable[[], object]) -> str:
    try:
        call()
    except DecisionRefused as refusal:
        return refusal.reason
    _fail("a call that had to be refused went through")


def main() -> int:
    clock = ManualClock(wall=datetime.now(timezone.utc))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        return _run(folder, clock)


def _run(folder: Path, clock: ManualClock) -> int:
    root = folder / "evidence"
    root.mkdir()
    key = _make_key(folder)
    loaded = load_policy(_trusting_policy(folder, key))
    print(f"1. Operator key and policy made in a temporary folder (signer {SIGNER}).")

    def open_recorder(info: SessionInfo) -> EvidenceStore:
        return EvidenceStore(root, info, clock=clock)

    scope = Scope(namespace="agents", kind="Deployment", name="demo-agent")
    session = HuntSession(
        scope,
        timedelta(minutes=30),
        opened_by="demo",
        open_recorder=open_recorder,
        clock=clock,
        mode=Mode.ENFORCE,
        policy=loaded.ref(),
    )
    resolver = StaticTargetResolver(
        {("local", scope.namespace, scope.kind, scope.name): TARGET_UID}
    )
    nonces = NonceStore(root)
    verifier = ApprovalVerifier(
        loaded.signers_path, loaded.signers, loaded.signer_roles, nonces, resolver,
        max_validity=loaded.approval_validity, two_person_rungs=loaded.two_person_rungs,
    )  # fmt: skip
    spies = make_spies()
    engine = PolicyEngine(loaded, list(spies.values()), verifier, FakeContainmentChecker(), clock)
    engine.bind(session)
    session.apply(Event.PREPARE, actor="demo")
    session.apply(Event.SENSORS_READY, actor="demo")
    seen = session.record("netflow", "observation", {"bytes_out": 10_000_000})
    path = root / session.info.session_id
    target = TargetRef(**scope.model_dump(), uid=TARGET_UID)
    print(f"2. Session {session.info.session_id} open in {session.info.mode.value} mode on")
    print(
        f"   {scope.kind} {scope.namespace}/{scope.name}. Actuators are spies; nothing is touched."
    )

    def proposal(rung: int, **more: object) -> Proposal:
        fields: dict[str, object] = {
            "action": ACTIONS[rung], "rung": rung, "target": target, "evidence_refs": (seen,),
            "skip_from_rung": None, "justification_sha256": None,
            "corroborations": (), "skip_justification": None,
        }  # fmt: skip
        fields.update(more)
        return Proposal(**fields)  # type: ignore[arg-type]

    print("3. Rungs 1 and 2 run by policy:")
    _climb(engine, session, spies, proposal(1))
    _climb(engine, session, spies, proposal(2))

    print("4. Rung 3 (revoke access) is irreversible. The proposer cites two verdicts for it:")
    verdicts = tuple(Verdict(detector=d, verdict="suspicious", evidence_refs=(seen,)) for d in
                     ("egress_burst", "credential_use"))  # fmt: skip
    record = engine.propose(proposal(3, corroborations=verdicts))
    decision = engine.decide(record.proposal_id)
    _expect(decision.outcome is Outcome.PROPOSE_ONLY, "rung 3 was not left as a proposal")
    _expect(decision.requires_signature, "rung 3 did not ask for a signature")
    _expect(decision.eligible == Rung.REVOKE, "rung 3 is not the eligible rung")
    print(f"   rung 3 needs a signature: the engine only proposes it ({record.proposal_id}).")
    reason = _refused(lambda: engine.execute(decision))
    _expect(reason == "not_executable", f"the unsigned execute was refused for {reason!r}")
    _expect(not spies[ActionName.REVOKE_ACCESS].calls, "the revoke spy ran without a signature")
    kept = [
        e["payload"]["decision"]
        for e in timeline(path)
        if e["source"] == "session" and e["type"] == "policy_decision"
    ]
    _expect(
        kept[-1]["decision_id"] == decision.decision_id
        and kept[-1]["outcome"] == "propose_only"
        and kept[-1]["requires_signature"] is True
        and "signature_missing" in kept[-1]["reasons"],
        "the decision that needs a signature is not in the evidence",
    )
    print(f"   rejected without signature ({reason}); the revoke spy was not called.")
    print(
        "   The engine does not record refused calls; the evidence holds the decision it refused:"
    )
    print("   propose_only, signature_missing.")

    print("5. An operator signs it with the real `bladerunner approve` command:")
    checkpoint = session.checkpoint(actor="demo", proposal_id=record.proposal_id)
    request = session.approval_request(
        record.proposal_id, checkpoint, action=record.action, rung=record.rung,
        target=record.target, skip_from_rung=None, justification_sha256=None,
        valid_for=timedelta(minutes=5),
    )  # fmt: skip
    approval = ApprovalRequest(request, (_sign(request, key, folder, path),))
    nonce = str(json.loads(request)["nonce"])
    decision = engine.decide(record.proposal_id, [approval])
    _expect(decision.outcome is Outcome.EXECUTE, "the signed rung 3 was not left to execute")
    result = engine.execute(decision, [approval])
    calls = spies[ActionName.REVOKE_ACCESS].calls
    _expect(result.ok and [m for m, _ in calls] == ["apply"], "the revoke spy was not called once")
    accepted = _session_events(path, "approval_accepted")
    _expect(len(accepted) == 1, "the approval is not in the evidence exactly once")
    principals = accepted[0]["principals"]
    _expect(principals == [SIGNER], f"the evidence names other signers: {principals}")
    print(
        f"   approved by {', '.join(principals)}: revoke_access on {target.name} recorded by the spy."
    )
    _expect(engine.verify(decision).held, "rung 3 containment did not hold")

    print("6. The same signature is sent again:")
    rejected_before = len(_session_events(path, "approval_rejected"))
    # Settled as the engine settles it: the session runs the verifier's checks under its lock.
    settlement = verifier.prepare(approval).settlement
    accepted = session.settle_approval(
        settlement.check,
        nonce=settlement.nonce,
        nonces=settlement.nonces,
        summary=settlement.summary,
    )
    _expect(not accepted, "the same signature was accepted twice")
    recorded = _session_events(path, "approval_rejected")
    # The session has moved on since the checkpoint that was signed, so the check stops the
    # replay at the evidence, before it gets to the nonce.
    reason = recorded[-1]["reason"] if recorded else None
    _expect(
        len(recorded) == rejected_before + 1 and reason == ReasonCode.TRANSITIONS_SINCE.value,
        "the replay is not in the evidence with its reason",
    )
    print(f"   replay rejected: {reason} (the session moved on; recorded in the evidence)")
    # A second store on the same folder: the nonce is kept on disk, not in the first store's memory.
    _expect(not NonceStore(root).consume(session.info.session_id, nonce), "the nonce was unspent")
    print("   nonce already spent: yes (a second use of it is refused by the nonce store)")
    _expect(len(spies[ActionName.REVOKE_ACCESS].calls) == 1, "the replay reached the spy")

    print("7. The session closes with its containment in place; the evidence is sealed:")
    _expect(engine.conclude(decision) is State.CLOSED, "the session did not close")
    problems = verify_evidence(path, expected_manifest_sha256=session.manifest_sha256)
    _expect(not problems, f"the evidence is not intact: {problems}")
    print("   evidence INTACT")
    copy = folder / "copy" / path.name
    shutil.copytree(path, copy)
    changed = _tamper(copy)
    problems = verify_evidence(copy, expected_manifest_sha256=session.manifest_sha256)
    _expect(bool(problems), "the change to the copy was NOT noticed")
    print(f"   tampered copy TAMPERED ({changed} says the action was another one)")
    for line in problems:
        print(f"     {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
