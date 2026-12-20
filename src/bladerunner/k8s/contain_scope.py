# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a contain grant names, resolved by the granter with its own reads (ADR-015 item 5).

Never from the order: an order names the target pod by name and uid, and the granter follows the
owners from the API itself, so a compromised controller (through the engine's resolver) cannot
name another Deployment.

1. ``GET`` the pod: its uid must be the order's (``target_recreated`` otherwise).
2. Its ``ownerReferences`` entry with ``controller: true``: if it is an ``apps`` ReplicaSet, ``GET``
   it, whose uid must be the reference's (``owner_recreated`` otherwise). Any other controller
   (StatefulSet, DaemonSet, Job) gets no owner rule.
3. The ReplicaSet's controller, if it is an ``apps`` Deployment, the same way.
4. ``LIST`` the HPAs of the namespace (``autoscaling/v2``): the one whose ``scaleTargetRef`` is that
   Deployment. None: no HPA rule; more than one: ``ambiguous_hpa``. An HPA that targets the
   ReplicaSet, or the Deployment through another group than ``apps``, is not found: no HPA
   rule, so no HPA pin (fails closed). What its behaviour was is kept (``hpa_prior``): the
   admission lets the actuator pin from that value, and release back to it, only.

Which of the Deployment and the HPA carry Flux's labels is kept too (``gitops``): the grant says,
before any action, that a suspension would freeze them (``k8s.gitops``).

An answer that is not shaped as expected is ``malformed_answer``. An API error propagates
(``ApiError``, ``KubeError``) and the granter codes it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final, Protocol

from bladerunner.k8s.gitops import flux_managed
from bladerunner.k8s.session_rbac import ContainScope, Owner

TARGET_RECREATED: Final = "target_recreated"
OWNER_RECREATED: Final = "owner_recreated"
AMBIGUOUS_HPA: Final = "ambiguous_hpa"
MALFORMED: Final = "malformed_answer"
REFUSALS: Final = frozenset({TARGET_RECREATED, OWNER_RECREATED, AMBIGUOUS_HPA, MALFORMED})

_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SELECT_POLICIES: Final = frozenset({"Max", "Min", "Disabled"})
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")


class ScopeRefused(Exception):
    """The scope could not be resolved: ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ReadClient(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...


def pod_path(namespace: str, name: str) -> str:
    return f"/api/v1/namespaces/{namespace}/pods/{name}"


def apps_path(namespace: str, resource: str, name: str) -> str:
    return f"/apis/apps/v1/namespaces/{namespace}/{resource}/{name}"


def hpas_path(namespace: str) -> str:
    return f"/apis/autoscaling/v2/namespaces/{namespace}/horizontalpodautoscalers"


def metadata_of(found: object) -> dict[str, Any]:
    """The metadata of an object the API answered, or ``ScopeRefused`` (``malformed_answer``)."""
    metadata = found.get("metadata") if type(found) is dict else None
    if type(metadata) is not dict:
        raise ScopeRefused(MALFORMED)
    return metadata


def _owner(found: object) -> Owner:
    metadata = metadata_of(found)
    name, uid = metadata.get("name"), metadata.get("uid")
    if type(name) is not str or not _NAME.fullmatch(name):
        raise ScopeRefused(MALFORMED)
    if type(uid) is not str or not _UID.fullmatch(uid):
        raise ScopeRefused(MALFORMED)
    return Owner(name, uid)


def controller_of(found: object) -> tuple[str, str, str, str] | None:
    """``(apiVersion, kind, name, uid)`` of the object's controller, or None."""
    references = metadata_of(found).get("ownerReferences", [])
    if type(references) is not list:
        raise ScopeRefused(MALFORMED)
    for reference in references:
        if type(reference) is not dict:
            raise ScopeRefused(MALFORMED)
        if reference.get("controller") is not True:
            continue
        parts = tuple(reference.get(key) for key in ("apiVersion", "kind", "name", "uid"))
        if not all(type(part) is str for part in parts):
            raise ScopeRefused(MALFORMED)
        api, kind, name, uid = parts
        if not _NAME.fullmatch(name) or not _UID.fullmatch(uid):  # type: ignore[arg-type]
            raise ScopeRefused(MALFORMED)
        return api, kind, name, uid  # type: ignore[return-value]
    return None


def _apps_owner(
    client: ReadClient, namespace: str, found: object, kind: str, resource: str
) -> tuple[Owner, dict[str, Any]] | None:
    """The object's controller if it is the ``apps`` ``kind``, read and checked by uid."""
    controller = controller_of(found)
    if controller is None:
        return None
    api, found_kind, name, uid = controller
    if found_kind != kind or api.split("/")[0] != "apps":
        return None
    read = client.get(apps_path(namespace, resource, name))
    owner = _owner(read)
    if owner.name != name or owner.uid != uid:
        raise ScopeRefused(OWNER_RECREATED)
    return owner, read


def scales_deployment(hpa: object, deployment: str) -> bool:
    """Whether ``hpa`` scales the ``apps`` Deployment of that name."""
    spec = hpa.get("spec") if type(hpa) is dict else None
    ref = spec.get("scaleTargetRef") if type(spec) is dict else None
    if type(ref) is not dict:
        raise ScopeRefused(MALFORMED)
    api = ref.get("apiVersion")
    group = api.split("/")[0] if type(api) is str else ""
    return ref.get("kind") == "Deployment" and ref.get("name") == deployment and group == "apps"


def hpa_prior(hpa: object) -> str | None:
    """``none`` for an HPA with no behaviour, ``<up>/<down>`` (the ``selectPolicy`` of each
    direction), or None for one that does not read so: its pin is then refused."""
    spec = hpa.get("spec") if type(hpa) is dict else None
    behaviour = spec.get("behavior") if type(spec) is dict else None
    if behaviour is None:
        return "none"
    if type(behaviour) is not dict:
        return None
    policies: list[Any] = [
        side.get("selectPolicy") if type(side) is dict else None
        for side in (behaviour.get("scaleUp"), behaviour.get("scaleDown"))
    ]
    if any(type(policy) is not str or policy not in _SELECT_POLICIES for policy in policies):
        return None
    return "/".join(policies)


def _hpa(
    client: ReadClient, namespace: str, deployment: str
) -> tuple[Owner | None, str | None, bool]:
    found = client.get(hpas_path(namespace))
    items = found.get("items") if type(found) is dict else None
    if type(items) is not list:
        raise ScopeRefused(MALFORMED)
    matching = [
        (_owner(item), hpa_prior(item), flux_managed(item))
        for item in items
        if scales_deployment(item, deployment)
    ]
    if len(matching) > 1:
        raise ScopeRefused(AMBIGUOUS_HPA)
    return matching[0] if matching else (None, None, False)


def resolve_scope(client: ReadClient, namespace: str, pod: str, uid: str) -> ContainScope:
    """The scope of a contain grant on ``namespace/pod`` whose uid the order names. See the
    module. Raises ``ScopeRefused`` with a fixed code."""
    found = client.get(pod_path(namespace, pod))
    target = _owner(found)
    if target.name != pod:
        raise ScopeRefused(MALFORMED)
    if target.uid != uid:
        raise ScopeRefused(TARGET_RECREATED)
    replicaset = _apps_owner(client, namespace, found, "ReplicaSet", "replicasets")
    if replicaset is None:
        return ContainScope(pod=target)
    deployment = _apps_owner(client, namespace, replicaset[1], "Deployment", "deployments")
    if deployment is None:
        return ContainScope(pod=target, replicaset=replicaset[0])
    hpa, prior, hpa_flux = _hpa(client, namespace, deployment[0].name)
    flux = (("deployment", flux_managed(deployment[1])), ("hpa", hpa_flux))
    return ContainScope(
        pod=target,
        replicaset=replicaset[0],
        deployment=deployment[0],
        hpa=hpa,
        hpa_prior=prior,
        gitops=tuple(name for name, managed in flux if managed),
    )
