# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The checks of ``tests/integration/test_promoted_extension_kind.py``, with no cluster: on the
evidence that the engine writes of a signed promotion and a signed extension, and on the contain
Role that the granter makes. Each one fails if what it looks at is wrong."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.hunt.evidence import timeline
from bladerunner.k8s.session_rbac import ContainScope, Owner, contain_role, session_binding
from tests.integration.test_promoted_extension_kind import (
    ACTOR,
    EXTRA_S,
    check_regranted,
    check_story,
    seconds,
)
from tests.operator_rig import UID, OperatorRig

NAME, SESSION = "suspect-0", "hs-0123456789abcdef"
OLD, NEW = 1_800_000_000, 1_800_000_000 + EXTRA_S
FULL = ContainScope(
    pod=Owner(NAME, UID),
    replicaset=Owner("web-7d9f", "1b5e7f9a-1111-4222-8333-944455556666"),
    deployment=Owner("web", "2b5e7f9a-1111-4222-8333-944455556666"),
    hpa=Owner("web", "3b5e7f9a-1111-4222-8333-944455556666"),
)


def _role(expires_at: int, uid: str, scope: ContainScope = FULL) -> dict[str, Any]:
    made = contain_role(session_id=SESSION, namespace="agents", scope=scope, expires_at=expires_at)
    made["metadata"]["uid"] = uid  # the API's
    return made


# --- the Role ---------------------------------------------------------------------------------------


def test_a_role_made_again_until_the_new_expiry_passes() -> None:
    check_regranted(_role(OLD, "a"), _role(NEW, "b"), OLD, NEW)


def test_so_does_its_binding() -> None:
    def binding(expires_at: int, uid: str) -> dict[str, Any]:
        made = session_binding(
            session_id=SESSION,
            mode="contain",
            namespace="agents",
            target_pod=NAME,
            expires_at=expires_at,
        )
        made["metadata"]["uid"] = uid
        return made

    check_regranted(binding(OLD, "a"), binding(NEW, "b"), OLD, NEW)
    other = binding(NEW, "b")
    other["subjects"][0]["name"] = "bladerunner-controller"
    with pytest.raises(AssertionError):
        check_regranted(binding(OLD, "a"), other, OLD, NEW)


def test_a_role_that_is_not_made_again_or_moves_does_not() -> None:
    wider = _role(NEW, "b")
    wider["rules"][0]["verbs"].append("delete")
    moved = _role(NEW, "b", ContainScope(pod=Owner("another", UID)))
    for after in (_role(OLD, "a"), _role(OLD, "b"), _role(NEW, "a"), wider, moved):
        with pytest.raises(AssertionError):
            check_regranted(_role(OLD, "a"), after, OLD, NEW)


# --- the evidence -----------------------------------------------------------------------------------


@pytest.fixture
def told(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> Iterator[tuple[list[dict[str, Any]], int, int]]:
    """The events of a session that was promoted and extended through the engine's socket, both
    signed, with its two expiries."""
    rigs: list[OperatorRig] = []

    def verifiers(session: Any) -> Any:
        policy = rigs[0].policy
        verifier = ApprovalVerifier(
            policy.signers_path,
            policy.signers,
            policy.signer_roles,
            rigs[0].nonces,
            rigs[0].resolver,
            max_validity=policy.approval_validity,
            two_person_rungs=policy.two_person_rungs,
        )
        return verifier.extension_verifier(session)

    def granted(action: str) -> tuple[bool, str]:  # as the granter answers
        return True, "regranted" if action == "regrant" else "granted"

    rig = OperatorRig(tmp_path, approval_keys, granted=granted, extension_verifiers=verifiers)
    rigs.append(rig)
    try:
        session_id = rig.start("observe")
        old = seconds(rig.call("session.status", session_id=session_id)["expires_at"])

        def signed(asking: str, op: str, **args: object) -> Any:
            asked = rig.call(asking, session_id=session_id, actor=ACTOR, **args)["request"]
            signatures = rig.sign(asked, "carol@security")
            return rig.call(
                op, session_id=session_id, actor=ACTOR, request=asked, signatures=signatures, **args
            )

        signed("session.promotion_request", "session.promote")
        extended = signed("session.extension_request", "session.extend", extra_s=EXTRA_S)
        assert extended["contain_regrant"] == {"answer": "granted", "outcome": "regranted"}
        rig.call("session.abort", session_id=session_id, actor=ACTOR)
        yield timeline(rig.root / session_id), old, seconds(extended["expires_at"])
    finally:
        rig.close()


def test_the_evidence_tells_the_promotion_and_the_regrant(
    told: tuple[list[dict[str, Any]], int, int],
) -> None:
    events, old, new = told
    assert new == old + EXTRA_S
    role = _role(new, "b", ContainScope(pod=Owner(NAME, UID)))  # what the rig's granter answers
    check_story(events, old, new, role)
    types = [e.get("type") for e in events]
    wrong: list[list[dict[str, Any]]] = []
    for kind in ("mode_promoted", "contain_grant", "ttl_extended", "contain_regrant"):
        at = types.index(kind)
        wrong.append(events[:at] + events[at + 1 :])  # not there
        wrong.append([*events, events[at]])  # twice, or out of order
    for field, value in (("answer", "refused"), ("expires_at", old), ("scope", {"pod": None})):
        changed = copy.deepcopy(events)
        changed[types.index("contain_regrant")]["payload"][field] = value
        wrong.append(changed)
    for case in wrong:
        with pytest.raises((AssertionError, KeyError)):
            check_story(case, old, new, role)
    with pytest.raises(AssertionError):  # the Role has owners that the evidence does not name
        check_story(events, old, new, _role(new, "b"))
