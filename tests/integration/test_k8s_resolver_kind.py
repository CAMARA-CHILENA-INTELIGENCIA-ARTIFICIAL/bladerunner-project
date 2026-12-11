# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C12 on kind-bladerunner: the ``KubeTargetResolver`` reads the uid a pod has now, with the
controller's ServiceAccount, and the approval verifier refuses a signature made for a pod that
was recreated under the same name (``target_recreated``)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalRejected, VerifiedApproval
from bladerunner.hunt.proposals import TargetRef
from bladerunner.k8s.resolver import KubeTargetResolver
from tests.approval_bench import Bench
from tests.hunt_fakes import verify_approval
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.conftest import Pods

pytestmark = pytest.mark.integration

NAME = "suspect-0"  # the bench's session scope


def _resolver(cluster: Cluster) -> KubeTargetResolver:
    client = cluster.client("bladerunner-controller", SYSTEM)
    return KubeTargetResolver(client, cluster="kind-bladerunner", namespaces=frozenset({AGENTS}))


def _target(uid: str) -> TargetRef:
    return TargetRef(cluster="kind-bladerunner", namespace=AGENTS, kind="Pod", name=NAME, uid=uid)


def test_the_resolver_reads_the_uid_of_the_pod_now(cluster: Cluster, pods: Pods) -> None:
    pods.delete(NAME)
    uid = pods.create(NAME)
    resolver = _resolver(cluster)
    assert resolver.current_uid(_target(uid)) == uid
    new_uid = pods.recreate(NAME)
    assert new_uid != uid
    assert resolver.current_uid(_target(uid)) == new_uid
    pods.delete(NAME)
    assert resolver.current_uid(_target(uid)) is None  # a 404 is "not found"


def test_an_approval_for_the_live_pod_is_accepted(
    cluster: Cluster, pods: Pods, tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    pods.delete(NAME)
    uid = pods.create(NAME)
    bench = Bench(tmp_path, approval_keys, resolver=_resolver(cluster), target_ref=_target(uid))
    verified = verify_approval(bench.verifier, bench.request(), bench.session)
    assert isinstance(verified, VerifiedApproval)


def test_a_pod_recreated_under_the_same_name_is_target_recreated(
    cluster: Cluster, pods: Pods, tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    """C12: the signature names the uid of the pod the operator saw. The pod is recreated with
    the same name before the approval is checked: another uid, so it is refused."""
    pods.delete(NAME)
    uid = pods.create(NAME)
    bench = Bench(tmp_path, approval_keys, resolver=_resolver(cluster), target_ref=_target(uid))
    request = bench.request()
    assert pods.recreate(NAME) != uid
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is ReasonCode.TARGET_RECREATED
    assert bench.rejections() == ["target_recreated"]
