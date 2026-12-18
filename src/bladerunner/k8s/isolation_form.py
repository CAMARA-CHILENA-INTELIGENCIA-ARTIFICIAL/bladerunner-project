# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter's decision of the isolation form (ADR-016 items 1 and 2, as amended on 2026-12-18).

``decide_form`` reads, with the granter's own rights and never from the order, starting from the
scope it resolved (``k8s.contain_scope``):

1. the ReplicaSet of the scope (``GET``): same uid, still controlled by the scope's Deployment,
   one replica in its spec and at most one in its status, and its ``pod-template-hash`` label,
   read from the label and never from the suffix of its name. The label can be patched and its
   selector cannot: the label must be the hash the selector holds (``template_hash_mismatch``
   otherwise), which is the one every replacement carries;
2. the Deployment (``GET``): same uid, ``spec.replicas`` 1, and no rollout in progress:
   ``status.observedGeneration`` equal to ``metadata.generation``, ``status.replicas`` and
   ``status.updatedReplicas`` 1. Readiness is not asked for: the suspect controls it;
3. the ReplicaSets of the namespace (``LIST``, filtered by the Deployment's ``matchLabels``): no
   other one controlled by the Deployment has replicas, in its spec or its status;
4. the live pods of the namespace with that hash (``LIST``, filtered by the label and by a field
   selector that leaves out ``Failed`` and ``Succeeded``): each is owned by the scope's
   ReplicaSet, by uid (the target and its replacements, not other pods), and at most one of them
   is listed. An ended pod is not isolated by either form, so it changes nothing of what the wide
   policy covers; listing it would let a suspect that evicts itself again and again fill the list
   and force the narrow form by itself.

All of it gives ``wide`` with the hash. Anything else is ``narrow`` with its reason; so is an API
error (``read_failed``), an answer of another shape (``malformed_answer``) and a list that does
not fit in ``LIST_LIMIT`` items or says more are left (``list_too_long``): any doubt is narrow.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Protocol

from bladerunner.k8s.client import KubeError
from bladerunner.k8s.contain_scope import ScopeRefused, apps_path, controller_of, metadata_of
from bladerunner.k8s.session_rbac import ContainScope, Owner
from bladerunner.policy.isolation import (
    HASH_SHARED,
    LIST_TOO_LONG,
    MALFORMED,
    NO_DEPLOYMENT,
    NO_TEMPLATE_HASH,
    OTHER_REPLICASET_ACTIVE,
    OWNER_CHANGED,
    READ_FAILED,
    REPLICAS_NOT_ONE,
    ROLLOUT_IN_PROGRESS,
    TEMPLATE_HASH_MISMATCH,
    TWO_LIVE_PODS,
    IsolationChoice,
    is_template_hash,
)

TEMPLATE_HASH_LABEL: Final = "pod-template-hash"
LIST_LIMIT: Final = 500
_ENDED: Final = frozenset({"Failed", "Succeeded"})
LIVE_ONLY: Final = "status.phase!=Failed,status.phase!=Succeeded"


class ReadClient(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...


class _Narrow(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def decide_form(client: ReadClient, namespace: str, scope: ContainScope) -> IsolationChoice:
    """The isolation form for ``scope`` in ``namespace``. See the module. Never raises for what
    the API answers."""
    if scope.replicaset is None or scope.deployment is None:
        return IsolationChoice.narrow(NO_DEPLOYMENT)
    try:
        return IsolationChoice.wide(
            _wide_hash(client, namespace, scope.replicaset, scope.deployment)
        )
    except _Narrow as exc:
        return IsolationChoice.narrow(exc.reason)
    except KubeError:
        return IsolationChoice.narrow(READ_FAILED)
    except (ScopeRefused, ValueError, TypeError, KeyError, AttributeError):
        return IsolationChoice.narrow(MALFORMED)


def _wide_hash(client: ReadClient, namespace: str, replicaset: Owner, deployment: Owner) -> str:
    """The hash, if every condition of the wide form holds; ``_Narrow`` otherwise."""
    rs = client.get(apps_path(namespace, "replicasets", replicaset.name))
    if not _is(rs, replicaset) or not _controlled_by(rs, deployment):
        raise _Narrow(OWNER_CHANGED)
    template_hash = _labels(rs).get(TEMPLATE_HASH_LABEL)
    if not is_template_hash(template_hash):
        raise _Narrow(NO_TEMPLATE_HASH)
    rs_spec = _part(rs, "spec")
    selected = _part(_part(rs_spec, "selector"), "matchLabels").get(TEMPLATE_HASH_LABEL)
    if selected is None:
        raise _Narrow(NO_TEMPLATE_HASH)
    if selected != template_hash:
        raise _Narrow(TEMPLATE_HASH_MISMATCH)
    if _count(rs_spec, "replicas", default=None) != 1:
        raise _Narrow(REPLICAS_NOT_ONE)
    if (_count(_part(rs, "status", optional=True), "replicas") or 0) > 1:
        raise _Narrow(REPLICAS_NOT_ONE)
    found = client.get(apps_path(namespace, "deployments", deployment.name))
    if not _is(found, deployment):
        raise _Narrow(OWNER_CHANGED)
    spec, status = _part(found, "spec"), _part(found, "status", optional=True)
    if _count(spec, "replicas", default=None) != 1:
        raise _Narrow(REPLICAS_NOT_ONE)
    generation = metadata_of(found).get("generation")
    if (
        type(generation) is not int
        or status.get("observedGeneration") != generation
        or _count(status, "replicas") != 1
        or _count(status, "updatedReplicas") != 1
    ):
        raise _Narrow(ROLLOUT_IN_PROGRESS)
    selector = _part(spec, "selector", optional=True).get("matchLabels", {})
    for item in _list(client, f"/apis/apps/v1/namespaces/{namespace}/replicasets", selector):
        if not _controlled_by(item, deployment) or _is(item, replicaset):
            continue
        spec_of, status_of = _part(item, "spec"), _part(item, "status", optional=True)
        if _count(spec_of, "replicas", default=1) or _count(status_of, "replicas"):
            raise _Narrow(OTHER_REPLICASET_ACTIVE)
    live = 0
    pods = _list(
        client,
        f"/api/v1/namespaces/{namespace}/pods",
        {TEMPLATE_HASH_LABEL: template_hash},
        LIVE_ONLY,
    )
    for pod in pods:
        owner = controller_of(pod)
        if owner is None or owner[1] != "ReplicaSet" or owner[3] != replicaset.uid:
            raise _Narrow(HASH_SHARED)
        if _part(pod, "status", optional=True).get("phase") not in _ENDED:
            live += 1  # an API that ignored the field selector is still read right
    if live > 1:
        raise _Narrow(TWO_LIVE_PODS)
    return str(template_hash)


def _is(found: object, owner: Owner) -> bool:
    metadata = metadata_of(found)
    return metadata.get("name") == owner.name and metadata.get("uid") == owner.uid


def _controlled_by(found: object, owner: Owner) -> bool:
    controller = controller_of(found)
    return controller is not None and controller[1] == "Deployment" and controller[3] == owner.uid


def _labels(found: object) -> dict[str, Any]:
    labels = metadata_of(found).get("labels", {})
    if type(labels) is not dict:
        raise ValueError("labels")
    return labels


def _part(found: object, key: str, *, optional: bool = False) -> dict[str, Any]:
    part = found.get(key) if type(found) is dict else None
    if part is None and optional:
        return {}
    if type(part) is not dict:
        raise ValueError(key)
    return part


def _count(part: Mapping[str, Any], key: str, default: int | None = 0) -> int | None:
    """A replica count: an int, or ``default`` when the API left it out (a zero is omitted)."""
    value = part.get(key, default)
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError(key)
    return value


def _list(client: ReadClient, path: str, labels: object, fields: str | None = None) -> list[object]:
    """The items of a list filtered by ``labels`` (a ``matchLabels``) and ``fields`` (a field
    selector), bounded by ``LIST_LIMIT``: ``_Narrow`` (``list_too_long``) if it does not fit."""
    if type(labels) is not dict or not all(
        type(k) is str and type(v) is str for k, v in labels.items()
    ):
        raise ValueError("matchLabels")
    query = {"limit": str(LIST_LIMIT)}
    if labels:
        query = {"labelSelector": ",".join(f"{k}={v}" for k, v in labels.items()), **query}
    if fields is not None:
        query = {**{k: v for k, v in query.items() if k != "limit"}, "fieldSelector": fields}
        query["limit"] = str(LIST_LIMIT)
    found = client.get(path, query)
    items = found.get("items") if type(found) is dict else None
    metadata = found.get("metadata", {}) if type(found) is dict else None
    if type(items) is not list or type(metadata) is not dict:
        raise ValueError("a list")
    if metadata.get("continue") or metadata.get("remainingItemCount") or len(items) > LIST_LIMIT:
        raise _Narrow(LIST_TOO_LONG)
    return items
