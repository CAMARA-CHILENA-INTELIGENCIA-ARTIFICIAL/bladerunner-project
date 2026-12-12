# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The Kubernetes ``TargetResolver``: the uid an object has now (diseño §5).

Before any call to the API it checks the target against three lists, and anything outside them
is ``None`` (not found) with no request made:

* the kind is in ``KINDS`` (Pod, Deployment, ReplicaSet, StatefulSet), the kinds a proposal may
  name;
* ``TargetRef.cluster`` is the cluster this deployment runs in, as configured;
* the namespace is one of the huntable namespaces.

A 404 is ``None``. Any other failure raises (the client's typed errors, or ``MalformedResponse``
for an answer about another object or without a valid uid), and the policy engine turns it into
``DecisionRefused`` (``target_unresolved``). The engine calls it outside the session's lock.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final, Protocol

from bladerunner.hunt.proposals import TargetRef
from bladerunner.k8s.client import MalformedResponse, NotFound

# kind -> (API group, version, plural). The core group is "".
KINDS: Final[Mapping[str, tuple[str, str, str]]] = MappingProxyType(
    {
        "Pod": ("", "v1", "pods"),
        "Deployment": ("apps", "v1", "deployments"),
        "ReplicaSet": ("apps", "v1", "replicasets"),
        "StatefulSet": ("apps", "v1", "statefulsets"),
    }
)
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")  # as TargetRef has it


class ApiReader(Protocol):
    """What the resolver needs of ``KubeClient``."""

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...


def object_path(kind: str, namespace: str, name: str) -> str:
    """The API path of one namespaced object of a kind in ``KINDS``."""
    if kind not in KINDS:
        raise ValueError("kind is not in the allow-list")
    group, version, plural = KINDS[kind]
    base = f"/api/{version}" if not group else f"/apis/{group}/{version}"
    return f"{base}/namespaces/{namespace}/{plural}/{name}"


class KubeTargetResolver:
    """Reports the current uid of a target in the configured cluster and namespaces."""

    def __init__(self, client: ApiReader, *, cluster: str, namespaces: frozenset[str]) -> None:
        if type(cluster) is not str or not _LABEL.fullmatch(cluster):
            raise ValueError("cluster must be a DNS label")
        if type(namespaces) is not frozenset or not namespaces:
            raise ValueError("namespaces must be a non-empty frozenset")
        if any(type(n) is not str or not _LABEL.fullmatch(n) for n in namespaces):
            raise ValueError("namespaces must be DNS labels")
        self._client = client
        self._cluster = cluster
        self._namespaces = namespaces

    def current_uid(self, target: TargetRef) -> str | None:
        """The uid the object has now; ``None`` if it is gone or out of scope."""
        if (
            target.cluster != self._cluster
            or target.namespace not in self._namespaces
            or target.kind not in KINDS
        ):
            return None  # nothing is asked of the API
        try:
            found = self._client.get(object_path(target.kind, target.namespace, target.name))
        except NotFound:
            return None
        metadata = found.get("metadata")
        if (
            found.get("kind") != target.kind
            or type(metadata) is not dict
            or metadata.get("name") != target.name
            or metadata.get("namespace") != target.namespace
        ):
            raise MalformedResponse("the API answered about another object")
        uid = metadata.get("uid")
        if type(uid) is not str or not _UID.fullmatch(uid):
            raise MalformedResponse("the object has no valid uid")
        return uid
