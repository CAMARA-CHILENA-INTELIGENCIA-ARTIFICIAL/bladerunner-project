# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Turning CCHIA off on kind-bladerunner (ADR-017, amendment 2): the same script that turned it on
takes back everything the ``cchia`` component added.

It changes the deployment, so it is a group of its own, the last one: ``CCHIA=on bash
deploy/kind/up.sh``, ``pytest -m cchia_on`` and then ``pytest -m cchia_turn_off``, which leaves the
cluster with CCHIA off, as the gate needs it."""

from __future__ import annotations

import os
import subprocess

import pytest

from tests.integration import cchia_rig as rig
from tests.integration.cluster import ROOT, SYSTEM, Cluster
from tests.test_spike_scripts import _bash

pytestmark = pytest.mark.cchia_turn_off


def test_up_turns_cchia_off_and_takes_back_its_right(cluster: Cluster) -> None:
    for kind in ("role", "rolebinding"):  # on: what must go is there
        cluster.kubectl("get", kind, rig.TOKEN_RIGHT, "-n", SYSTEM, "-o", "name")
    try:
        bash = _bash()
    except pytest.skip.Exception as exc:
        pytest.fail(f"deploy/kind/up.sh cannot run: {exc}")
    done = subprocess.run(
        [bash, "deploy/kind/up.sh"],
        cwd=ROOT,
        env={name: value for name, value in os.environ.items() if name != "CCHIA"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=1800,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    rig.assert_nothing_of_cchia_is_left(cluster)
