# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""K16 (TASK-016) on kind-bladerunner: an action that hangs cannot keep a session open.

The actuator runs here with the deployed one's key, settings and ServiceAccount, and with a client
whose every call takes ``SLOW_S``, under the time the client waits for an answer: no call fails,
and the suspension as a whole, 21 calls or more, would need more than its deadline. Its first write
is the eighth call, well inside it. Two ways out:

* left alone, it ends by its own deadline (``partial_deadline_exceeded``: the pins were written),
  with an answer the engine still waits for, and the session then closes by its TTL;
* with the TTL expiring while it hangs, its first pin already written, the engine's sweep does not
  wait for it: the order is canceled at once, the actuator stops at its next call instead of going on
  to its deadline, and the session closes when that answer comes. What it wrote stays, and it
  isolates and stops nothing.

A TTL never closes a session in the middle of an action, nor in ``verifying``, whose deadlines
(``containing_s``, ``verifying_s``) abort it when nobody answers (``tests/test_hunt_session.py``)."""

from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.lifecycle import State
from bladerunner.k8s.client import ApiConfig, KubeClient
from bladerunner.policy.capability import ACTUATOR_CLIENT_TIMEOUT_S, SUSPEND_DEADLINE_S
from bladerunner.policy.remote import SUSPEND_WAIT_S
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.contain import until
from tests.integration.test_release_kind import (
    Desk,
    _events,
    _hunted,
    _local_desk,
    _policy_there,
)
from tests.integration.test_rungs_kind import Scene, scene, urls

pytestmark = pytest.mark.integration

__all__ = ["scene", "urls"]  # fixtures

SLOW_S = 3.0  # slow, not failing
assert 8 * SLOW_S < SUSPEND_DEADLINE_S < 21 * SLOW_S and SLOW_S < ACTUATOR_CLIENT_TIMEOUT_S


class _Slow(KubeClient):
    """The actuator's client on an API that answers every call, ``SLOW_S`` later."""

    calls = 0

    def __init__(self, config: ApiConfig) -> None:
        super().__init__(config)
        self.wrote = threading.Event()

    def _request(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        time.sleep(SLOW_S)
        return super()._request(*args, **kwargs)

    def patch(self, *args: Any, **kwargs: Any) -> Any:
        answer = super().patch(*args, **kwargs)
        self.wrote.set()
        return answer


@pytest.fixture
def slow_desk(
    cluster: Cluster, urls: tuple[str, str], tmp_path: Path, approval_keys: dict[str, Path]
) -> Iterator[tuple[Desk, _Slow]]:
    config = cluster.client("bladerunner-actuator", SYSTEM)._config
    client = _Slow(dataclasses.replace(config, timeout_s=ACTUATOR_CLIENT_TIMEOUT_S))
    with _local_desk(cluster, urls, tmp_path, approval_keys, client) as desk:
        yield desk, client


def _swept(desk: Desk, session_id: str) -> bool:
    """The engine's own sweep, which its process runs every ``SWEEP_PERIOD_S`` and the desk does
    not, closes what expired: it must not wait for the action either."""
    desk.hunt.sessions.sweep()
    return bool(_events(desk, session_id, "containment_active"))


def test_a_hung_action_ends_by_its_deadline_and_the_session_by_its_ttl(
    cluster: Cluster, slow_desk: tuple[Desk, _Slow], scene: Scene
) -> None:
    desk, client = slow_desk
    session, name, pod = _hunted(cluster, desk, scene)
    session_id, metadata = session.info.session_id, pod["metadata"]
    began = time.monotonic()
    result, _ = desk.hunt.suspend(session, metadata["name"], metadata["uid"])
    took = time.monotonic() - began
    print(f"K16: {result.detail} after {took:.1f} s and {client.calls} calls, {result.notes}")
    assert (result.ok, result.detail) == (False, "partial_deadline_exceeded"), result
    assert {"deployment_pinned", "deployment_prior_unpaused"} <= set(result.notes), result.notes
    assert SUSPEND_DEADLINE_S - SLOW_S < took < SUSPEND_WAIT_S, took
    calls = client.calls
    engine = desk.hunt.sessions.engine(session_id)
    assert engine is not None
    engine.continue_hunt(desk.hunt.decision)  # it isolated: the session is not closed by it
    assert session.state is State.OBSERVING
    session._expires_at = datetime.now(timezone.utc)
    until(lambda: _swept(desk, session_id), 10, "the close")
    assert session.state is State.CLOSED
    (active,) = _events(desk, session_id, "containment_active")
    assert [rung["decision_id"] for rung in active["rungs"]] == ["dc-1"], active
    assert client.calls == calls  # nothing went on behind the answer
    assert cluster.get("deployment", name, "-n", AGENTS)["spec"]["paused"] is True


def test_a_session_whose_ttl_expires_under_a_hung_action_closes_when_it_is_cut(
    cluster: Cluster, slow_desk: tuple[Desk, _Slow], scene: Scene
) -> None:
    desk, client = slow_desk
    session, name, pod = _hunted(cluster, desk, scene)
    session_id, metadata = session.info.session_id, pod["metadata"]
    errors: list[str] = []

    def hang() -> None:
        try:
            desk.hunt.suspend(session, metadata["name"], metadata["uid"])
        except Exception as exc:  # noqa: BLE001 - the session closed under it
            errors.append(type(exc).__name__)

    thread = threading.Thread(target=hang)
    thread.start()
    assert client.wrote.wait(SUSPEND_DEADLINE_S), client.calls
    assert thread.is_alive()
    calls, expired = client.calls, time.monotonic()
    session._expires_at = datetime.now(timezone.utc)
    desk.hunt.sessions.sweep()
    swept = time.monotonic() - expired
    assert swept < SLOW_S and thread.is_alive()  # it did not wait for the action
    until(lambda: _swept(desk, session_id), SUSPEND_DEADLINE_S, "the close")
    closed = time.monotonic() - expired
    thread.join(SUSPEND_DEADLINE_S)
    print(f"K16: swept in {swept:.2f} s, closed {closed:.1f} s after the TTL, {errors}")
    assert not thread.is_alive()
    assert session.state is State.CLOSED
    time.sleep(2 * SLOW_S)
    assert client.calls <= calls + 1  # the cancel reached the actuator: at most the call in flight
    assert not _policy_there(cluster, session_id)
    assert cluster.get("deployment", name, "-n", AGENTS)["spec"]["paused"] is True
    assert "behavior" not in cluster.get("hpa", name, "-n", AGENTS)["spec"]
