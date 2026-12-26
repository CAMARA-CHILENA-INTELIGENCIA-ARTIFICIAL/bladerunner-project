# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How the kind tests read the state of a container's processes: from its node. A ``kubectl exec``
would run in the pod, where the sensor sees it and the detectors take it for the agent's. And how
they read that a container is between two runs, from its status."""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.contain import between_runs, process_states

NODE = """\
1 pid:[1] 0 S 1
700 pid:[7] 65535 S 700 1
710 pid:[7] 10002 T 710 7
720 pid:[7] 10002 T 720 20
730 pid:[7] 10001 S 730 31
740 pid:[7] 10002 Z 740 32
750 pid:[8] 10002 S 750 9
760 pid:[7] 10002
"""


def test_only_the_agents_own_processes_are_read() -> None:
    """Not PID 1 of its namespace, a zombie, the sensor (another user) or another pod's; one that
    ended while it was read says nothing."""
    assert process_states(NODE, 710) == ["T", "T"]
    assert process_states(NODE, 750) == ["S"]


def test_the_agent_as_pid_1_is_not_one_that_can_be_suspended() -> None:
    assert process_states("810 pid:[9] 10002 S 810 1\n820 pid:[9] 10002 R 820 5\n", 810) == ["R"]


@pytest.mark.parametrize("text", ["", NODE])
def test_a_container_that_is_not_there_is_an_error(text: str) -> None:
    with pytest.raises(AssertionError):
        process_states(text, 999)


ENDED = {"terminated": {"exitCode": 1, "reason": "Error"}}


@pytest.mark.parametrize("state", [ENDED, {"waiting": {"reason": "CrashLoopBackOff"}}])
def test_a_container_in_its_back_off_is_between_two_runs(state: dict[str, Any]) -> None:
    """The kubelet says ``terminated`` for most of the back-off."""
    assert between_runs({"restartCount": 2, "state": state})
    assert between_runs({"restartCount": 5, "state": state})


@pytest.mark.parametrize(
    "status",
    [
        {"restartCount": 3, "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}}},
        {"restartCount": 0, "state": {"waiting": {"reason": "ContainerCreating"}}},
        {"restartCount": 2, "state": {"waiting": {"reason": "ContainerCreating"}}},
        {"restartCount": 2, "state": {"waiting": {}}},
        {"restartCount": 0, "state": ENDED},  # the kubelet starts it again at once
        {"restartCount": 1, "state": ENDED},
        {"restartCount": 2, "state": {}},
        {"restartCount": 2},
        {"state": ENDED},
        {},
    ],
)
def test_a_container_that_runs_or_starts_or_says_nothing_is_not(status: dict[str, Any]) -> None:
    assert not between_runs(status)
