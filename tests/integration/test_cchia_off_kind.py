# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The default deployment on kind-bladerunner, where CCHIA is off (ADR-017, amendment 2)."""

from __future__ import annotations

import json

import pytest

from bladerunner.k8s.session_rbac import binding_name, role_name
from tests.integration.cluster import AGENTS, SYSTEM, Cluster, cchia_is_on
from tests.integration.conftest import Pods
from tests.integration.test_cli_hunt_kind import _bound, _until, ctl

pytestmark = pytest.mark.integration

_EVENTS = """
import json, sys
from pathlib import Path
from bladerunner.hunt.evidence import timeline
events = timeline(Path(sys.argv[1]) / sys.argv[2], source="session")
print(json.dumps([[e["type"], e["payload"]] for e in events if e["type"].startswith("cchia")]))
"""


def test_a_session_of_the_default_deployment_runs_no_cchia_and_says_so(
    cluster: Cluster, pods: Pods
) -> None:
    if cchia_is_on(cluster):
        pytest.fail("this cluster has CCHIA turned on: run deploy/kind/up.sh without CCHIA=on")
    (pod,) = cluster.get(
        "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller"
    )["items"]
    assert {c["name"] for c in pod["spec"]["containers"]} == {"controller", "engine"}
    assert ctl(cluster, "status")["engine"]["cchia"] == "off"
    name = "it-cchia-off"
    pods.create(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    try:
        # CCHIA's pair would be made right after observe's, in the same order: once the engine has
        # the granter's answer there is nothing more to come.
        _until(lambda: _bound(cluster, session_id), 30, "the observe binding")
        config = json.loads(
            cluster.exec("engine", "cat", "/etc/bladerunner/engine/config.json").stdout
        )
        found = cluster.exec(
            "engine", "python", "-I", "-c", _EVENTS, config["evidence_dir"], session_id
        )
        assert json.loads(found.stdout) == [
            ["cchia_off", {"status": "not_run", "reason": "disabled_by_configuration"}]
        ]
        closed = ctl(cluster, "hunt", "close", session_id, "--actor", "it-operator")
        assert closed["state"] == "closed"
        for kind, named in (("role", role_name), ("rolebinding", binding_name)):
            done = cluster.kubectl(
                "get", kind, named(session_id, "cchia"), "-n", AGENTS,
                "--ignore-not-found", "-o", "name",
            )  # fmt: skip
            assert done.stdout.strip() == "", kind
    finally:
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)
