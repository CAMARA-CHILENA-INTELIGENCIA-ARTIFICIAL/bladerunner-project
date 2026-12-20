# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A session in ``enforce`` with a containment in place, and a person who may release it."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from bladerunner.approval import sshsig
from bladerunner.approval.canonical import canonical
from bladerunner.approval.verifier import ApprovalRequest
from bladerunner.hunt.release import RELEASE_STEPS, ReleasePlan
from tests.approval_bench import Bench, draft, target
from tests.hunt_fakes import EngineDriver

ROLES: Mapping[str, frozenset[int | str]] = {
    "operator": frozenset({1, 2, "extend_ttl", "promote_enforce", "release_containment"}),
    "security": frozenset({1, 2, 3, 4, "extend_ttl", "promote_enforce", "release_containment"}),
}
CODES = {
    "resume": "resume_unverified",
    "policy": "isolation_policy_released",
    "label": "quarantine_label_released",
    "deployment": "deployment_released",
    "hpa": "hpa_released",
}


def done(*names: str) -> list[dict[str, object]]:
    """The steps of a release that did ``names``, in the order of the release."""
    return [{"step": s, "code": CODES[s], "done": True} for s in RELEASE_STEPS if s in names]


PINNED = (
    "deployment_pinned",
    "deployment_prior_unpaused",
    "hpa_pinned",
    "hpa_prior_up_max_down_min",
)


class Contained(Bench):
    """``dc-1``, a rung 1 that held, with the session back in ``observing``. With ``held`` False
    it failed and the session is in ``proposal``; with ``contained`` False nothing was done."""

    def __init__(
        self,
        tmp_path: Path,
        keys: Mapping[str, Path],
        *,
        roles: Mapping[str, frozenset[int | str]] = ROLES,
        contained: bool = True,
        held: bool = True,
        ok: bool = True,
        detail: str = "suspended_and_isolated",
        notes: Sequence[str] = PINNED,
        signal: bool = True,
        verifier: bool = True,
    ) -> None:
        super().__init__(tmp_path, keys, roles=roles, checkpoint=False, late_extension=True)
        self.driver = EngineDriver(self.session)
        if verifier:
            self.session.bind_release_verifier(self.verifier.release_verifier(self.session))
        self.driver.decide(outcome="reject")  # ``dc-1``: the bench's own proposal, not this one
        if contained:
            self.propose()
            self.authorize()
            self.finish_action(ok=ok, detail=detail, notes=notes, signal=signal)
            self.driver.verified(held=held)
            if held:
                self.driver.continue_hunt()

    def propose(self, action: str = "suspend", rung: int = 1) -> None:
        self.driver.propose(draft(rung).model_copy(update={"action": action}))

    def authorize(self) -> None:
        self.driver.decide()
        self.driver.authorize()

    def finish_action(
        self, *, ok: bool = True, detail: str, notes: Sequence[str], signal: bool | None
    ) -> None:
        decision = self.driver.decision
        assert decision is not None
        self.session.engine_finish(
            self.driver.binding,
            decision,
            actor="engine",
            ok=ok,
            detail=detail,
            notes=notes,
            signal_sent=signal,
        )

    def request(  # type: ignore[override]
        self,
        *principals: str,
        action: str = "release_containment",
        valid_for: timedelta = timedelta(minutes=5),
        **changes: Any,
    ) -> ApprovalRequest:
        """A release signed over a new checkpoint. ``changes`` replace fields of the payload."""
        checkpoint = self.session.checkpoint(actor="carol")
        release = action == "release_containment"
        data = self.session.approval_request(
            None,
            checkpoint,
            action=action,
            rung=0,
            target=target(),
            valid_for=valid_for,
            session_expires_at=self.session.expires_at,
            applied=(self.session.applied or ("dc-2",)) if release else None,
        )
        if changes:
            data = canonical({**json.loads(data), **changes})
        return ApprovalRequest(data, self.sign(data, *(principals or ("carol@security",))))

    def release(self, request: ApprovalRequest) -> ReleasePlan:
        return self.session.engine_release(self.driver.binding, actor="carol", approval=request)

    def finish(
        self,
        plan: ReleasePlan,
        steps: Sequence[Mapping[str, object]],
        *,
        lifted: Collection[str] = (),
        detail: str = "release_partial",
        notes: Sequence[str] = (),
        known: bool = True,
    ) -> bool:
        return self.session.engine_released(
            self.driver.binding,
            plan.release_id,
            actor="engine",
            detail=detail,
            steps=steps,
            lifted=frozenset(lifted),
            notes=notes,
            known=known,
        )
