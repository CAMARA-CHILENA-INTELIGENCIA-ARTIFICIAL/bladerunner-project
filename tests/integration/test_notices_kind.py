# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""D41 on kind-bladerunner, through the deployed engine: what it contains with no signature is told
to the operator in three places, and the three say the same: the session's evidence, the log of the
engine's container and ``hunt status``.

It needs the arena (``deploy/kind/arena.sh up``): the detectors propose on its agent."""

from __future__ import annotations

import json
from typing import Any

import pytest

from bladerunner.hunt.notices import AUTHORIZED, ENDED, NOTICE, NOTICE_FAILED
from tests.integration.cchia_rig import controller_pod
from tests.integration.cluster import Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import remove_session
from tests.integration.test_cli_hunt_kind import _signed_ctl, ctl
from tests.integration.test_detectors_kind import (
    CRED,
    S1,
    _detected,
    _go,
    _of,
    _only_proposes,
    _run,
    arena_mounted,
)
from tests.integration.test_ephemeral_kind import (
    _abort,
    _events,
    _start,
    _until,
    one_session_at_a_time,
)

__all__ = ["arena_mounted", "one_session_at_a_time"]  # fixtures

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _with_the_arena(arena_mounted: None) -> None:
    """Every test here runs the arena's agent."""


def logged(text: str, session_id: str) -> list[dict[str, Any]]:
    """The notices of ``session_id`` in the engine's log, in order."""
    mark = f"{session_id}: operator notice: "
    return [json.loads(line.split(mark, 1)[1]) for line in text.splitlines() if mark in line]


def test_an_automatic_containment_is_told_in_the_evidence_the_log_and_the_status(
    cluster: Cluster, pods: Pods
) -> None:
    name = _run(cluster, pods, S1)
    session_id = _start(cluster, name)
    try:
        _go(cluster, name)
        _detected(cluster, session_id, CRED, "honeytoken_endpoint")
        _only_proposes(cluster, session_id, CRED)
        assert ctl(cluster, "hunt", "status", session_id)["notice"] is None  # nothing was done
        argv = ("hunt", "promote", session_id, "--actor", "it-operator")
        assert _signed_ctl(cluster, argv, argv)["mode"] == "enforce"

        def told() -> list[dict[str, Any]]:
            return [e["payload"] for e in _of(_events(cluster, session_id), "session", NOTICE)]

        _until(
            lambda: {AUTHORIZED, ENDED} <= {notice["about"] for notice in told()},
            120,
            "the notices that an action was authorized and that it ended",
        )
        pod = controller_pod(cluster)["metadata"]["name"]

        def in_the_log() -> list[dict[str, Any]]:
            done = cluster.kubectl("logs", "-n", "bladerunner-system", pod, "-c", "engine")
            return logged(done.stdout, session_id)

        def agree() -> bool:  # another may be told between one read and the next
            before = told()
            shown = ctl(cluster, "hunt", "status", session_id)["notice"]
            in_log = in_the_log()
            if told() != before:
                return False
            said = [{k: v for k, v in notice.items() if k != "actor"} for notice in before]
            assert in_log == said
            shown = {k: v for k, v in shown.items() if k not in ("still_lost", "still_in_doubt")}
            assert shown == before[-1]
            return True

        _until(agree, 60, "a moment with no new notice")
        kinds = [notice["about"] for notice in told()]
        assert kinds.index(AUTHORIZED) < kinds.index(ENDED)
        assert _of(_events(cluster, session_id), "session", NOTICE_FAILED) == []
        print("notices:", kinds)
    finally:
        _abort(cluster, session_id)
        remove_session(cluster, session_id)
