# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""TASK-014 E7b on kind-bladerunner: CCHIA's cluster collectors (``kubectl-rbac`` and
``kubectl-workloads``) run with a kubeconfig of the ``bladerunner-cchia`` ServiceAccount, which
only gets and lists in the scope namespace, and with the ``kubectl`` pinned in
``scripts/k8s_pins.py``. A session's before-assessment then holds what the collectors read, and
enters the session's evidence (the ``cchia_assessment`` event and the sealed ``cchia/before``
files). Here CCHIA runs from the workstation, as a library; ``test_cchia_on_kind.py`` has the one
of the deployment. The account holds nothing at rest: a test that reads the cluster opens a
deployed session first, with CCHIA turned on (``cchia_on``), whose own ``br-<session>-cchia`` Role
gives the account its reads."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from bladerunner import cchia
from bladerunner.cchia import runner
from bladerunner.hunt.evidence import EvidenceStore, timeline, verify_evidence
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.session import HuntSession, Scope
from tests.hunt_fakes import TEST_POLICY
from tests.integration import cchia_rig as rig
from tests.integration.cluster import AGENTS, CONTEXT, ROOT, SYSTEM, Cluster, tool
from tests.integration.conftest import Pods
from tests.integration.contain import until

pytestmark = pytest.mark.cchia_on

ACCOUNT = "bladerunner-cchia"
AS_ACCOUNT = f"system:serviceaccount:{SYSTEM}:{ACCOUNT}"
COLLECTORS = ("kubectl-rbac", "kubectl-workloads")


def _kubeconfig(cluster: Cluster, folder: Path) -> Path:
    """A kubeconfig of the CCHIA account alone: a ten-minute token and the cluster's CA."""
    token = cluster.kubectl(
        "create", "token", ACCOUNT, "-n", SYSTEM, "--duration=10m"
    ).stdout.strip()
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [
            {
                "name": CONTEXT,
                "cluster": {
                    "server": cluster.server,
                    "certificate-authority": str(cluster.ca_file),
                },
            }
        ],
        "users": [{"name": ACCOUNT, "user": {"token": token}}],
        "contexts": [{"name": CONTEXT, "context": {"cluster": CONTEXT, "user": ACCOUNT}}],
        "current-context": CONTEXT,
    }
    path = folder / "cchia-kubeconfig"
    # The token is a credential: owner-only, in a private folder removed after the test.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as out:
        out.write(yaml.safe_dump(config))
    return path


@pytest.fixture
def private() -> Iterator[Path]:
    """A folder of the test's own (mode 0700 where the OS has modes), removed after it."""
    folder = Path(tempfile.mkdtemp(prefix="br-cchia-"))
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _config(cluster: Cluster, folder: Path) -> cchia.CchiaConfig:
    kubectl = tool("kubectl")
    if kubectl is None:
        pytest.fail("kubectl pinned by sha256 is required")
    config = cchia.default_config(
        ROOT,
        deadline_s=300.0,
        collector_timeout_s=60,
        collectors=COLLECTORS,
        kubeconfig=_kubeconfig(cluster, folder),
        kubectl=Path(kubectl),
    )
    if not config.python.is_file() or not config.entry.is_file():
        pytest.fail("the CCHIA venv (scripts/cchia_env.py) and the submodule are required")
    return config


def _hunt(root: Path, config: cchia.CchiaConfig) -> HuntSession:
    """A session on the benign agent: CCHIA's before-assessment runs as it opens."""
    return HuntSession(
        Scope(cluster=CONTEXT, namespace=AGENTS, kind="Pod", name="benign-agent"),
        timedelta(hours=1),
        opened_by="it-operator",
        open_recorder=lambda info: EvidenceStore(root, info),
        policy=TEST_POLICY,
        assessor=cchia.CchiaAssessor(config),
    )


def _cchia_events(root: Path, session: HuntSession) -> list[tuple[str, dict[str, Any]]]:
    events = timeline(root / session.info.session_id, source="session")
    return [(e["type"], e["payload"]) for e in events if str(e["type"]).startswith("cchia_")]


def _can_i(cluster: Cluster, verb: str, resource: str, namespace: str | None) -> bool:
    """``kubectl auth can-i`` as the account; ``pods/log`` is the resource ``pods``, subresource
    ``log`` (written as one word, can-i would read ``log`` as a pod's name)."""
    kind, _, sub = resource.partition("/")
    extra = [f"--subresource={sub}"] if sub else []
    where = ["-n", namespace] if namespace else ["--all-namespaces"]
    done = cluster.kubectl(
        "auth", "can-i", verb, kind, *extra, *where, f"--as={AS_ACCOUNT}", check=False
    )
    answer = done.stdout.strip()
    assert answer in ("yes", "no"), done.stderr
    return answer == "yes"


@pytest.fixture
def deployed(cluster: Cluster, pods: Pods) -> Iterator[str]:
    """A session of the deployment, with its CCHIA Role and binding: the account's only rights."""
    name = f"it-cchia-{secrets.token_hex(3)}"
    pods.create(name)
    with rig.session(cluster, name) as session_id:
        until(lambda: rig.pair(cluster, session_id) == {"role", "rolebinding"}, 30, "cchia's pair")
        yield session_id


def test_the_cchia_account_only_gets_and_lists_in_the_scope_namespace(
    cluster: Cluster, deployed: str
) -> None:
    for verb, resource in [("get", "pods"), ("list", "deployments.apps"), ("list", "roles")]:
        assert _can_i(cluster, verb, resource, AGENTS), (verb, resource)
    for verb, resource, namespace in [
        ("watch", "pods", AGENTS),
        ("create", "pods", AGENTS),
        ("delete", "pods", AGENTS),
        ("get", "secrets", AGENTS),
        ("get", "configmaps", AGENTS),
        ("get", "pods/log", AGENTS),
        ("create", "pods/exec", AGENTS),
        ("list", "pods", SYSTEM),
        ("list", "pods", "default"),
        ("list", "clusterroles", None),
    ]:
        assert not _can_i(cluster, verb, resource, namespace), (verb, resource, namespace)
    rig.close(cluster, deployed)
    until(lambda: rig.pair(cluster, deployed) == set(), 60, "cchia's pair to go")
    until(lambda: not _can_i(cluster, "list", "pods", AGENTS), 10, "its right to go")


def test_cchia_runs_with_its_collectors_and_its_assessment_enters_the_evidence(
    cluster: Cluster, deployed: str, tmp_path: Path, private: Path
) -> None:
    config = _config(cluster, private)
    assert runner.pinned_kubectl_sha256() is not None
    root = tmp_path / "evidence"
    session = _hunt(root, config)
    events = _cchia_events(root, session)
    assert [(kind, payload["phase"]) for kind, payload in events] == [
        ("cchia_assessment", "before")
    ], events
    # What CCHIA wrote is sealed into the session's evidence and says what each collector read.
    folder = root / session.info.session_id
    assessment = json.loads((folder / "cchia" / "before" / "assessment.json").read_text("utf-8"))
    collectors = {c["collector_id"]: c["status"] for c in assessment["scope"]["collectors"]}
    assert set(COLLECTORS) <= set(collectors), collectors
    assert collectors["kubectl-workloads"] == "AVAILABLE", collectors
    # The cluster-wide part of kubectl-rbac is refused to the account: never "available".
    assert collectors["kubectl-rbac"] != "AVAILABLE", collectors
    session.apply(Event.ABORT, actor="it-operator")
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []
    manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
    assert "cchia/before/assessment.json" in manifest["files"]
