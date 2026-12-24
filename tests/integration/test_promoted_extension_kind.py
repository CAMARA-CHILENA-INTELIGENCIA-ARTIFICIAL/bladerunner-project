# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""TASK-016 on kind-bladerunner, through the deployed engine: a promoted session's signed extension
regrants its contain Role, in the same shape and until the new expiry, and the evidence in the
controller pod says so.

Nothing of the engine runs here. The promotion and the extension are signed with the kind test key
and sent with ``bladerunner-ctl``, the granter in the cluster makes the Role, and the events are
read back from the engine container's own folder. The target has a ReplicaSet, a Deployment and an
HPA, so the Role has every rule there is. ``tests/test_promoted_extension.py`` runs the checks below
on what the product's own code makes, with no cluster."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from bladerunner.k8s.session_rbac import (
    EXPIRES_AT_ANNOTATION,
    granted_scope,
    role_name,
    stamp,
)
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.contain import ACTUATOR, can_i, present, remove_session, until
from tests.integration.test_cli_hunt_kind import _signed_ctl, ctl
from tests.integration.test_ephemeral_kind import _abort, _events, _start, one_session_at_a_time
from tests.integration.workloads import SHARED, contain_workloads, pod_of

__all__ = ["one_session_at_a_time"]  # fixture

pytestmark = pytest.mark.integration

ACTOR = "it-operator"
EXTRA_S = 300
STORY = ("mode_promoted", "contain_grant", "ttl_extended", "contain_regrant")


def seconds(iso: str) -> int:
    """The expiry that the engine shows, as the grants carry it."""
    return int(datetime.fromisoformat(iso).timestamp())


def check_regranted(before: dict[str, Any], after: dict[str, Any], old: int, new: int) -> None:
    """``after`` is the contain Role or binding ``before`` made again: another object (the granter
    holds no ``patch``) that differs in nothing but its expiry, ``old`` then and ``new`` now."""
    assert new > old
    assert before["metadata"]["uid"] != after["metadata"]["uid"]
    for obj, expires in ((before, old), (after, new)):
        assert obj["metadata"]["annotations"][EXPIRES_AT_ANNOTATION] == stamp(expires)

    def shape(obj: dict[str, Any]) -> dict[str, Any]:
        metadata = obj["metadata"]
        kept = {k: v for k, v in metadata["annotations"].items() if k != EXPIRES_AT_ANNOTATION}
        return {
            "name": metadata["name"],
            "labels": metadata["labels"],
            "annotations": kept,
            **{part: obj[part] for part in ("rules", "roleRef", "subjects") if part in obj},
        }

    assert shape(after) == shape(before)


def check_story(events: list[dict[str, Any]], old: int, new: int, role: dict[str, Any]) -> None:
    """The evidence tells the promotion, the grant, the extension and the regrant, once each and in
    that order, with both expiries and with the scope that ``role`` holds."""
    told = [e for e in events if e.get("source") == "session" and e.get("type") in STORY]
    assert tuple(e["type"] for e in told) == STORY
    promoted, grant, extended, regrant = (e["payload"] for e in told)
    assert promoted["actor"] == extended["actor"] == ACTOR
    assert promoted["principals"], "nobody signed the promotion"
    assert (grant["answer"], grant["expires_at"]) == ("granted", old)
    assert seconds(extended["expires_at"]) == new
    assert (regrant["answer"], regrant["expires_at"]) == ("granted", new)
    scope = granted_scope(role)
    owners = {"pod": scope.pod, "replicaset": scope.replicaset}
    owners |= {"deployment": scope.deployment, "hpa": scope.hpa}
    for kind, owner in owners.items():
        named = None if owner is None else {"name": owner.name, "uid": owner.uid}
        assert grant["scope"][kind] == regrant["scope"][kind] == named, kind


def test_a_signed_extension_regrants_contain_through_the_deployed_engine(cluster: Cluster) -> None:
    with contain_workloads(cluster):
        pod = pod_of(cluster, SHARED)["metadata"]["name"]
        session_id = _start(cluster, pod)
        contain = role_name(session_id, "contain")

        def made() -> list[dict[str, Any]]:
            return [cluster.get(kind, contain, "-n", AGENTS) for kind in ("role", "rolebinding")]

        try:
            old = seconds(ctl(cluster, "hunt", "status", session_id)["expires_at"])
            argv = ("hunt", "promote", session_id, "--actor", ACTOR)
            promoted = _signed_ctl(cluster, argv, argv)
            assert (promoted["mode"], promoted["contain"]["answer"]) == ("enforce", "granted")
            before = made()
            argv = ("hunt", "extend", session_id, "--seconds", str(EXTRA_S), "--actor", ACTOR)
            extended = _signed_ctl(cluster, argv, argv)
            # The engine waited for the granter's answer, so the new Role is there already.
            assert extended["contain_regrant"] == {"answer": "granted", "outcome": "regranted"}
            new = seconds(extended["expires_at"])
            assert new == old + EXTRA_S
            after = made()
            for one, other in zip(before, after, strict=True):
                check_regranted(one, other, old, new)
            assert granted_scope(after[0]).hpa is not None  # the fullest shape
            assert can_i(cluster, ACTUATOR, "patch", f"pod/{pod}")
            check_story(_events(cluster, session_id), old, new, after[0])
            # The close revokes what was regranted, and its evidence stays in the pod.
            ctl(cluster, "hunt", "abort", session_id, "--actor", ACTOR)
            for kind in ("role", "rolebinding"):
                until(
                    lambda kind=kind: not present(cluster, kind, contain),  # type: ignore[misc]
                    60,
                    f"the {kind} of contain to go",
                )
            assert not can_i(cluster, ACTUATOR, "patch", f"pod/{pod}")
            check_story(_events(cluster, session_id), old, new, after[0])
        finally:
            _abort(cluster, session_id)
            remove_session(cluster, session_id)
