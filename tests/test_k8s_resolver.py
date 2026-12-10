# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The Kubernetes TargetResolver (C12): an allow-list of kinds, the configured cluster and the
huntable namespaces, checked before any call; a 404 is None and any other failure raises."""

from __future__ import annotations

import pytest

from bladerunner.hunt.proposals import TargetRef, TargetResolver
from bladerunner.k8s.client import Forbidden, MalformedResponse, NotFound, TransportError
from bladerunner.k8s.resolver import KINDS, KubeTargetResolver, object_path
from tests.k8s_fakes import SpyClient

UID = "0b5e7f9a-1111-4222-8333-944455556666"


def _target(**changes: str) -> TargetRef:
    fields = {
        "cluster": "kind-bladerunner",
        "namespace": "agents",
        "kind": "Pod",
        "name": "agent-0",
        "uid": UID,
    }
    fields.update(changes)
    return TargetRef(**fields)


def _resolver(spy: SpyClient) -> KubeTargetResolver:
    return KubeTargetResolver(spy, cluster="kind-bladerunner", namespaces=frozenset({"agents"}))


def _object(kind: str = "Pod", name: str = "agent-0", uid: str = UID) -> dict[str, object]:
    return {"kind": kind, "metadata": {"name": name, "namespace": "agents", "uid": uid}}


def test_the_allow_list_names_four_kinds() -> None:
    assert dict(KINDS) == {
        "Pod": ("", "v1", "pods"),
        "Deployment": ("apps", "v1", "deployments"),
        "ReplicaSet": ("apps", "v1", "replicasets"),
        "StatefulSet": ("apps", "v1", "statefulsets"),
    }


@pytest.mark.parametrize(
    ("kind", "path"),
    [
        ("Pod", "/api/v1/namespaces/agents/pods/agent-0"),
        ("Deployment", "/apis/apps/v1/namespaces/agents/deployments/agent-0"),
        ("ReplicaSet", "/apis/apps/v1/namespaces/agents/replicasets/agent-0"),
        ("StatefulSet", "/apis/apps/v1/namespaces/agents/statefulsets/agent-0"),
    ],
)
def test_each_kind_is_read_at_its_path(kind: str, path: str) -> None:
    assert object_path(kind, "agents", "agent-0") == path
    spy = SpyClient({path: _object(kind)})
    assert _resolver(spy).current_uid(_target(kind=kind)) == UID
    assert spy.calls == [("GET", path, None)]


def test_it_is_a_target_resolver() -> None:
    resolver: TargetResolver = _resolver(SpyClient())
    assert callable(resolver.current_uid)


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "Secret"},
        {"kind": "Job"},
        {"kind": "pod"},
        {"cluster": "other-cluster"},
        {"namespace": "kube-system"},
        {"namespace": "bladerunner-system"},
    ],
)
def test_out_of_scope_is_none_with_no_call_to_the_api(changes: dict[str, str]) -> None:
    spy = SpyClient()
    assert _resolver(spy).current_uid(_target(**changes)) is None
    assert spy.calls == []


def test_a_missing_object_is_none() -> None:
    spy = SpyClient({"/api/v1/namespaces/agents/pods/agent-0": NotFound(404, "GET")})
    assert _resolver(spy).current_uid(_target()) is None


def test_the_uid_returned_is_the_current_one_not_the_target_s() -> None:
    other = "99999999-1111-4222-8333-944455556666"
    spy = SpyClient({"/api/v1/namespaces/agents/pods/agent-0": _object(uid=other)})
    assert _resolver(spy).current_uid(_target()) == other


@pytest.mark.parametrize(
    "error", [Forbidden(403, "GET"), TransportError("x"), MalformedResponse("x")]
)
def test_any_other_failure_raises(error: Exception) -> None:
    spy = SpyClient({"/api/v1/namespaces/agents/pods/agent-0": error})
    with pytest.raises(type(error)):
        _resolver(spy).current_uid(_target())


@pytest.mark.parametrize(
    "answer",
    [
        {},
        {"metadata": None},
        {"kind": "Pod", "metadata": {"name": "agent-0", "namespace": "agents"}},
        {"kind": "Pod", "metadata": {"name": "agent-0", "namespace": "agents", "uid": 7}},
        {"kind": "Pod", "metadata": {"name": "agent-0", "namespace": "agents", "uid": "NOT/A"}},
        {"kind": "Pod", "metadata": {"name": "agent-1", "namespace": "agents", "uid": UID}},
        {"kind": "Pod", "metadata": {"name": "agent-0", "namespace": "other", "uid": UID}},
        {"kind": "Deployment", "metadata": {"name": "agent-0", "namespace": "agents", "uid": UID}},
    ],
)
def test_an_answer_for_another_object_or_without_a_uid_raises(
    answer: dict[str, object],
) -> None:
    spy = SpyClient({"/api/v1/namespaces/agents/pods/agent-0": answer})
    with pytest.raises(MalformedResponse):
        _resolver(spy).current_uid(_target())


@pytest.mark.parametrize(
    "options",
    [
        {"cluster": "", "namespaces": frozenset({"agents"})},
        {"cluster": "Bad_Name", "namespaces": frozenset({"agents"})},
        {"cluster": "c", "namespaces": frozenset()},
        {"cluster": "c", "namespaces": frozenset({"bad/ns"})},
        {"cluster": "c", "namespaces": {"agents"}},
    ],
)
def test_the_configuration_is_checked(options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        KubeTargetResolver(SpyClient(), **options)  # type: ignore[arg-type]


def test_object_path_refuses_a_kind_outside_the_list() -> None:
    with pytest.raises(ValueError):
        object_path("Secret", "agents", "x")
