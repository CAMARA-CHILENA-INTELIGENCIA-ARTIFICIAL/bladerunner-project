# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A hunt session in ``enforce`` with a proposal and a checkpoint, and a verifier for it.

Real evidence on disk, real ``ssh-keygen`` signatures, a ManualClock and a static resolver.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bladerunner.approval import sshsig
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.payload import ApprovalPayload, payload_bytes
from bladerunner.approval.signers import load_allowed_signers
from bladerunner.approval.verifier import ApprovalRequest, ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.corroborations import corroborations_sha256
from bladerunner.hunt.evidence import EvidenceStore, timeline
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.proposals import ProposalDraft, ProposalRecord, TargetRef, TargetResolver
from bladerunner.hunt.session import (
    Checkpoint,
    ExtensionVerifier,
    HuntSession,
    Mode,
    Scope,
    SessionInfo,
    deny_extension,
)
from tests.hunt_fakes import TEST_POLICY, FakeTargetResolver, open_proposal

START = datetime(2026, 1, 1, 12, 30, 45, 123456, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
UID = "0f6c2b1e-1111-4a2b-9c3d-0123456789ab"
OTHER_UID = "0f6c2b1e-2222-4a2b-9c3d-0123456789ab"
ROLES: Mapping[str, frozenset[int | str]] = {
    "operator": frozenset({1, 2}),
    "security": frozenset({1, 2, 3, 4, "extend_ttl"}),
}
TWO_PERSON = frozenset({3, 4})
VALIDITY = timedelta(minutes=10)
SIGNERS = ("alice@operator", "carol@security", "dave@security")


def target(name: str = "suspect-0", uid: str = UID) -> TargetRef:
    return TargetRef(cluster="local", namespace="agents", kind="Pod", name=name, uid=uid)


def draft(rung: int = 1, name: str = "suspect-0", ref: TargetRef | None = None) -> ProposalDraft:
    return ProposalDraft(
        action="isolate_network",
        rung=rung,
        target=ref or target(name),
        evidence_refs=("events/000001",),
        skip_from_rung=None,
        justification_sha256=None,
    )


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Bench:
    def __init__(
        self,
        tmp_path: Path,
        keys: Mapping[str, Path],
        *,
        rung: int = 1,
        signers: Iterable[str] = SIGNERS,
        roles: Mapping[str, frozenset[int | str]] = ROLES,
        ttl: timedelta = TTL,
        name: str = "suspect-0",
        root: Path | None = None,
        store: Callable[[Path, SessionInfo, ManualClock], EvidenceStore] | None = None,
        nonces: Any = None,
        checkpoint: bool = True,
        verify_extension: ExtensionVerifier = deny_extension,
        late_extension: bool = False,
        verdicts: list[dict[str, Any]] | None = None,
        resolver: TargetResolver | None = None,
        target_ref: TargetRef | None = None,
    ) -> None:
        """``late_extension`` wires the verifier's own extension verifier through the session's
        ``extension_verifier_factory`` instead of ``verify_extension``. ``verdicts`` are the
        corroborations the proposal is opened with. ``resolver`` and ``target_ref`` replace the
        static resolver and the proposal's target (the integration test on kind)."""
        self.keys = keys
        self.clock = ManualClock(START, 1000.25)
        self.root = root if root is not None else tmp_path / "evidence"
        self.root.mkdir(parents=True, exist_ok=True)
        self.resolver: Any = resolver or FakeTargetResolver(
            {("local", "agents", "Pod", "suspect-0"): UID, ("local", "agents", "Pod", "other"): UID}
        )
        self.signers_path = tmp_path / "policies" / "allowed_signers"
        self.signers_path.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        for principal in signers:
            pub = keys[principal].with_name(keys[principal].name + ".pub").read_text().split()
            lines.append(f'{principal} namespaces="{sshsig.NAMESPACE}" {pub[0]} {pub[1]}\n')
        self.signers_path.write_text("".join(lines), encoding="utf-8")
        self.allowed = load_allowed_signers(self.signers_path)
        self.nonces = nonces if nonces is not None else NonceStore(self.root)
        self.verifier = ApprovalVerifier(
            self.signers_path,
            self.allowed,
            roles,
            self.nonces,
            self.resolver,
            max_validity=VALIDITY,
            two_person_rungs=TWO_PERSON,
        )
        make = store or (lambda root, info, clock: EvidenceStore(root, info, clock=clock))
        extension: dict[str, Any] = (
            {"extension_verifier_factory": lambda s: self.verifier.extension_verifier(s)}
            if late_extension
            else {"verify_extension": verify_extension}
        )
        scope = SCOPE if target_ref is None else Scope(**target_ref.model_dump(exclude={"uid"}))
        self.session = HuntSession(
            scope,
            ttl,
            opened_by="alice",
            open_recorder=lambda info: make(self.root, info, self.clock),
            clock=self.clock,
            mode=Mode.ENFORCE,
            policy=TEST_POLICY,
            **extension,
        )
        self.folder = self.root / self.session.info.session_id
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")
        self.verdicts: list[dict[str, Any]] = list(verdicts or [])
        self.proposal: ProposalRecord = open_proposal(
            self.session, draft(rung, name, target_ref), actor="eng", corroborations=self.verdicts
        )
        self.cp: Checkpoint | None = None
        if checkpoint:
            self.take_checkpoint()

    def take_checkpoint(self) -> Checkpoint:
        self.cp = self.session.checkpoint(actor="alice", proposal_id=self.proposal.proposal_id)
        return self.cp

    def fields(self, **changes: Any) -> dict[str, Any]:
        cp = self.cp
        assert cp is not None
        base: dict[str, Any] = {
            "v": 2,
            "session_id": self.session.info.session_id,
            "proposal_id": self.proposal.proposal_id,
            "action": self.proposal.action,
            "rung": self.proposal.rung,
            "target": self.proposal.target.model_dump(),
            "evidence": {"seq": cp.seq, "sha256": cp.sha256},
            "skip_from_rung": None,
            "justification_sha256": None,
            "corroborations_sha256": corroborations_sha256(self.verdicts),
            "nonce": cp.nonce,
            "issued_at": stamp(cp.issued_wall),
            "expires_at": stamp(cp.issued_wall + timedelta(minutes=5)),
            "session_expires_at": None,
        }
        base.update(changes)
        return base

    def payload(self, **changes: Any) -> ApprovalPayload:
        return ApprovalPayload.model_validate(self.fields(**changes))

    def sign(self, data: bytes, *principals: str) -> tuple[bytes, ...]:
        return tuple(sshsig.sign(data, self.keys[p]) for p in principals or ("alice@operator",))

    def request(self, payload: ApprovalPayload | None = None, *principals: str) -> ApprovalRequest:
        data = payload_bytes(payload or self.payload())
        return ApprovalRequest(data, self.sign(data, *principals))

    def events(self, type: str) -> list[dict[str, Any]]:
        found = []
        for name in sorted((self.folder / "events").iterdir()):
            event = json.loads(name.read_bytes())
            if event.get("source") == "session" and event.get("type") == type:
                found.append(event["payload"])
        return found

    def rejections(self) -> list[str]:
        return [str(event["reason"]) for event in self.events("approval_rejected")]

    def timeline(self) -> list[dict[str, Any]]:
        return timeline(self.folder)
