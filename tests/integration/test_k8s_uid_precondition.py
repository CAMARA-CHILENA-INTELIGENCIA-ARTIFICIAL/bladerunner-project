# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C13 on kind-bladerunner: the actuator's uid precondition against the real API server, and
the codes it answers (c4a1 concerns 5 and 8, c4a3 concern 8).

The actuator runs here, in the test, with ``K_act`` and a ``KubeClient`` that acts as a test
ServiceAccount allowed to get, patch and delete pods in ``agents`` (what a contain session's
binding grants the actuator; only the granter may create that binding). Codes observed on kind
v0.33.0, node v1.37.0:

* JSON patch whose ``test /metadata/uid`` fails: 422;
* JSON patch ``add /metadata/labels/<key>`` on a pod with no labels map: 422;
* JSON patch ``test /metadata/labels`` with value ``null``: passes on a pod with no labels map,
  fails (422) on a pod with one, so it closes the window of the quarantine fallback;
* JSON merge patch with another ``metadata.uid``: 422 (not 409, as was assumed);
* DELETE with another ``preconditions.uid``: 409.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any

import pytest

from bladerunner.k8s.actuator import (
    QUARANTINE_ACTION,
    QUARANTINE_LABEL,
    Outcome,
    QuarantineLabelActuator,
)
from bladerunner.k8s.client import ApiError, Conflict, KubeClient, Unprocessable
from bladerunner.k8s.contain import ACCESS_REVIEWS_PATH
from bladerunner.policy.capability import KIND_ACT, OrderKey, OrderTarget, new_order, sign_order
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.conftest import Pods
from tests.k8s_fakes import act_parts

pytestmark = pytest.mark.integration

MUTATOR = "it-mutator"
SESSION = "hs-0123456789abcdef"
K_ACT = OrderKey(secrets.token_bytes(32))
OTHER_UID = "00000000-0000-4000-8000-000000000000"


class Recorder:
    """A ``KubeClient`` that records each mutating call and the status it got. Reads and the
    actuator's review of its own rights change nothing and are not recorded."""

    def __init__(self, client: KubeClient) -> None:
        self._client = client
        self.calls: list[tuple[str, int]] = []

    def _record(self, verb: str, call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        try:
            answer = call()
        except ApiError as exc:
            self.calls.append((verb, exc.status))
            raise
        self.calls.append((verb, 200))
        return answer

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        return self._client.get(path, query)

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        assert path == ACCESS_REVIEWS_PATH
        return self._client.create(path, obj)

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        return self._record("patch", lambda: self._client.patch(path, ops))

    def merge_patch(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        return self._record("merge_patch", lambda: self._client.merge_patch(path, obj))

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]:
        return self._record(
            "delete", lambda: self._client.delete(path, uid=uid, propagation=propagation)
        )


class _ReadsAs:
    """A client whose reads show ``uid``, as they did before the pod was recreated."""

    def __init__(self, client: KubeClient, uid: str) -> None:
        self._client = client
        self._uid = uid

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        found = self._client.get(path, query)
        return {**found, "metadata": {**found["metadata"], "uid": self._uid}}


@pytest.fixture(scope="module")
def mutator(cluster: Cluster) -> Iterator[KubeClient]:
    objects = [
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": MUTATOR, "namespace": AGENTS},
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": MUTATOR, "namespace": AGENTS},
            "rules": [
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "patch", "delete"]}
            ],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": MUTATOR, "namespace": AGENTS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": MUTATOR},
            "subjects": [{"kind": "ServiceAccount", "name": MUTATOR, "namespace": AGENTS}],
        },
    ]
    for obj in objects:
        done = cluster.create(obj)
        assert done.returncode == 0 or "AlreadyExists" in done.stderr, done.stderr
    try:
        yield cluster.client(MUTATOR, AGENTS)
    finally:
        for kind in ("rolebinding", "role", "serviceaccount"):
            cluster.kubectl("delete", kind, MUTATOR, "-n", AGENTS, "--ignore-not-found")


def _path(name: str) -> str:
    return f"/api/v1/namespaces/{AGENTS}/pods/{name}"


def _order(name: str, uid: str) -> bytes:
    target = OrderTarget(kind="Pod", namespace=AGENTS, name=name, uid=uid)
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id=f"dc-{secrets.randbelow(10**9)}",
        action=QUARANTINE_ACTION,
        target=target,
        now=time.time() + 1,  # its time is in whole seconds: never before the actuator started
        **act_parts(target),
    )
    return sign_order(K_ACT, order)


def _name() -> str:
    return f"it-{secrets.token_hex(4)}"


def _labels(pods: Pods, name: str) -> dict[str, str] | None:
    labels = pods.get(name)["metadata"].get("labels")
    return None if labels is None else dict(labels)


# --- C13: recreated between the decision and the action ------------------------------------


@pytest.mark.parametrize("labels", [{"app": "agent"}, None], ids=["labelled", "no-labels"])
def test_a_pod_recreated_between_the_decision_and_the_action_is_not_touched(
    mutator: KubeClient, pods: Pods, labels: dict[str, str] | None
) -> None:
    """C13: the decision names the uid of the pod it saw; the pod is recreated with the same
    name. The actuator reads another uid and writes nothing. Recreated after that read, the uid
    test of the write fails (422); nothing is applied either way."""
    name = _name()
    decided = pods.create(name, labels)
    now = pods.recreate(name, labels)
    assert now != decided
    recorder = Recorder(mutator)
    outcome = QuarantineLabelActuator(recorder, K_ACT).perform(_order(name, decided))
    assert outcome == Outcome(False, "target_recreated")
    assert recorder.calls == []
    late = Recorder(_ReadsAs(mutator, decided))  # the read came before the pod was recreated
    outcome = QuarantineLabelActuator(late, K_ACT).perform(_order(name, decided))
    assert outcome == Outcome(False, "precondition_failed_422")
    assert late.calls == [("patch", 422), ("patch", 422)]
    pod = pods.get(name)
    assert pod["metadata"]["uid"] == now
    assert _labels(pods, name) == labels  # nothing applied


def test_the_live_pod_is_quarantined_in_one_call(mutator: KubeClient, pods: Pods) -> None:
    name = _name()
    uid = pods.create(name, {"app": "agent"})
    recorder = Recorder(mutator)
    assert QuarantineLabelActuator(recorder, K_ACT).perform(_order(name, uid)) == Outcome(
        True, "quarantined"
    )
    assert recorder.calls == [("patch", 200)]
    assert _labels(pods, name) == {"app": "agent", QUARANTINE_LABEL: SESSION}


# --- c4a1 concern 5: a pod without a labels map --------------------------------------------


def test_a_pod_without_labels_takes_the_second_call(mutator: KubeClient, pods: Pods) -> None:
    """The first JSON patch adds under a missing map: 422. The second tests that the map is
    still missing (null) and adds the whole map: 200."""
    name = _name()
    uid = pods.create(name)
    assert _labels(pods, name) is None
    recorder = Recorder(mutator)
    assert QuarantineLabelActuator(recorder, K_ACT).perform(_order(name, uid)) == Outcome(
        True, "quarantined"
    )
    assert recorder.calls == [("patch", 422), ("patch", 200)]
    assert _labels(pods, name) == {QUARANTINE_LABEL: SESSION}


# --- c4a1 concern 8: the null test closes the fallback's window -----------------------------


def _null_test_patch(uid: str) -> list[dict[str, object]]:
    return [
        {"op": "test", "path": "/metadata/uid", "value": uid},
        {"op": "test", "path": "/metadata/labels", "value": None},
        {"op": "add", "path": "/metadata/labels", "value": {QUARANTINE_LABEL: SESSION}},
    ]


def test_a_null_test_of_the_labels_passes_only_while_there_are_none(
    mutator: KubeClient, pods: Pods
) -> None:
    bare, labelled = _name(), _name()
    bare_uid = pods.create(bare)
    labelled_uid = pods.create(labelled, {"app": "agent"})
    mutator.patch(_path(bare), _null_test_patch(bare_uid))
    assert _labels(pods, bare) == {QUARANTINE_LABEL: SESSION}
    with pytest.raises(Unprocessable):  # labels appeared: the map is never replaced
        mutator.patch(_path(labelled), _null_test_patch(labelled_uid))
    assert _labels(pods, labelled) == {"app": "agent"}


# --- c4a3 concern 8: what the API answers to a mismatched uid --------------------------------


def test_the_api_answers_a_merge_patch_with_another_uid_with_422(
    mutator: KubeClient, pods: Pods
) -> None:
    """Assumed 409 in c4a3; the API server answers 422 (the uid of the patched object would
    change, which is invalid). Nothing is applied either way."""
    name = _name()
    pods.create(name, {"app": "agent"})
    with pytest.raises(Unprocessable):
        mutator.merge_patch(
            _path(name), {"metadata": {"uid": OTHER_UID, "labels": {QUARANTINE_LABEL: SESSION}}}
        )
    assert _labels(pods, name) == {"app": "agent"}


def test_the_api_answers_a_delete_with_another_uid_with_409(
    mutator: KubeClient, pods: Pods
) -> None:
    name = _name()
    uid = pods.create(name)
    with pytest.raises(Conflict):
        mutator.delete(_path(name), uid=OTHER_UID)
    assert pods.get(name)["metadata"]["uid"] == uid
