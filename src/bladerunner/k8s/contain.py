# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The only path from an actuator's hook to the cluster: the objects of its order's scope.

``ScopedCluster`` reads and writes the pod, the ReplicaSet (read only), the Deployment and the HPA
that the signed order names (ADR-015 item 5), each by its name and its uid, and creates the
session's isolation policy, which it builds itself from the order (``isolate``, ``k8s.isolate``):
the uid of the pod is read right before. It adds a stopper of the order's session to the pod's
ephemeral containers (``attach_stopper``, ``k8s.suspend``), with the same test of the pod's uid. It offers no list, no other path and no client. What it enforces, whatever the hook does:

1. **Before its first call for the hook**, once, it checks

   * the actuator's own rights, with a ``SelfSubjectAccessReview`` of ``patch`` on the target pod,
     which every contain Role grants. A "no" is ``contain_not_bound``; an answer that says neither,
     or a "no" with an evaluation error, is ``rights_unknown``;
   * the order's scope against its own reads: the pod's controller is the ReplicaSet the order
     names, that one's is the Deployment, and the HPA scales that Deployment; the order names no
     owner that is not there, nor leaves one out (``scope_mismatch``). A pod with another uid is
     ``target_recreated``. In the wide isolation form the order's hash is the ReplicaSet's
     ``pod-template-hash`` label, never read from its name. A pod or an HPA the API no longer
     has (404) is not a failure of the check: a release names what was applied, so it works
     after the pod was replaced (ADR-016 item 9), and the Deployment's pin does not depend on its
     HPA. What is gone cannot be written either (its read and its write answer 404), and every
     object that is there is still checked, by its name and uid, with its links. A ReplicaSet
     or a Deployment that is gone fails the check: without it the scope cannot be checked.

   Neither check changes anything, so a refusal here leaves nothing applied. It is final, as is a
   check that fails for any other reason: a hook that swallows it and tries again gets the same
   failure, with no call made. The contain Role lets
   the actuator read one HPA by name and list none: an HPA the order does not name is not seen.
2. **Every read** is refused if the object found has another uid.
3. **Every write** is a JSON patch that starts with ``{"op": "test", "path": "/metadata/uid"}`` with
   the uid of the object it writes, so an object recreated under the same name is never changed
   (409 or 422).
4. **Right before every call**, the ones above included, ``proceed`` is asked: the base actuator
   refuses there a canceled decision, an action past its deadline (``ACTION_DEADLINE_S``, or
   ``SUSPEND_DEADLINE_S`` for ``suspend``) and an order past its expiry (``k8s.actuator``). ``proceed`` is told whether the call is a write.
5. A write that returned, or that may have applied, is told to ``landed``. Only a 4xx of the API
   server says that it did not apply; a lost answer, a 5xx, a 408 (which a proxy can answer) or any
   other status may hide one that did. It is told also if the hook swallows the failure: from then on no outcome of the action can say
   that nothing was applied.
6. A failed check, any other refusal of its own (an owner the order does not name, an object
   with another uid) and a write the API server refused are told to ``refused``, so a hook that swallows it cannot report a success
   when nothing was written.
7. A 404 is ``ObjectGone``, which names the object of the scope that answered it (``PART_POD``,
   ``PART_REPLICASET``, ``PART_DEPLOYMENT`` or ``PART_HPA``): the one a hook asked for, or another
   one that the check read.
8. **An order of release** (ADR-016 item 9) undoes what was applied, so the check does not need
   the scope as it was: an object that is gone or was replaced (another uid) is ``ObjectGone``,
   whichever it is, and a pod or a ReplicaSet that its owner let go of is still the one the order
   names. A link to another owner is ``scope_mismatch`` all the same. Only such an order deletes
   the session's isolation policy (``release_isolation``) or attaches a ``cont``, and it attaches
   no ``stop``.

A call already sent when the deadline passes is not cut: each step of it (the connection, the TLS
handshake, each read) may wait for the client's own timeout (``ACTUATOR_CLIENT_TIMEOUT_S``).
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Mapping
from typing import Any, Final, Protocol

from bladerunner.k8s.client import ApiError, Conflict, KubeError, NotFound
from bladerunner.k8s.contain_scope import (
    MALFORMED,
    TARGET_RECREATED,
    ScopeRefused,
    apps_path,
    controller_of,
    hpas_path,
    metadata_of,
    pod_path,
    scales_deployment,
)
from bladerunner.k8s.isolate import (
    ISOLATION_POLICY_DIFFERS,
    isolation_policy,
    policies_path,
    policy_name,
    same_policy,
)
from bladerunner.policy.capability import (
    WIDE,
    Order,
    OrderIsolation,
    OrderObject,
    OrderScope,
)

ACCESS_REVIEWS_PATH: Final = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
TEMPLATE_HASH_LABEL: Final = "pod-template-hash"

CONTAIN_NOT_BOUND: Final = "contain_not_bound"
RIGHTS_UNKNOWN: Final = "rights_unknown"
SCOPE_MISMATCH: Final = "scope_mismatch"
NOT_IN_SCOPE: Final = "not_in_scope"  # the hook asked for an owner the order does not name

PART_POD: Final = "pod"
PART_REPLICASET: Final = "replicaset"
PART_DEPLOYMENT: Final = "deployment"
PART_HPA: Final = "hpa"
_PATCH_OPS: Final = frozenset({"add", "remove", "replace", "test"})

Ops = list[dict[str, object]]


class ActionRefused(Exception):
    """An action refused before its next call: the outcome is ``detail``, not ok."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class ObjectGone(NotFound):
    """A 404 of the object of the scope that ``part`` names (see the module)."""

    def __init__(self, part: str, method: str) -> None:
        super().__init__(404, method)
        self.part = part


class ContainClient(Protocol):
    """What the actuator needs of ``KubeClient``."""

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]: ...

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]: ...

    def delete(self, path: str, *, uid: str | None = None) -> dict[str, Any]: ...


def refused_by_api(exc: Exception) -> bool:
    """Whether ``exc`` says that a write did not apply (rule 5 of the module)."""
    return isinstance(exc, ApiError) and 400 <= exc.status < 500 and exc.status != 408


def _dict(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _check_ops(ops: object) -> None:
    if type(ops) is not list or not ops:
        raise ValueError("ops must be a non-empty list")
    for op in ops:
        if (
            type(op) is not dict
            or op.get("op") not in _PATCH_OPS
            or type(op.get("path")) is not str
        ):
            raise ValueError("each op must be an add, remove, replace or test with a path")


def _check_rights(client: ContainClient, namespace: str, pod: str) -> None:
    review = client.create(
        ACCESS_REVIEWS_PATH,
        {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "spec": {
                "resourceAttributes": {
                    "group": "",
                    "resource": "pods",
                    "verb": "patch",
                    "namespace": namespace,
                    "name": pod,
                }
            },
        },
    )
    status = review.get("status")
    allowed = status.get("allowed") if type(status) is dict else None
    if allowed is True:
        return
    if type(status) is dict and allowed is False and not status.get("evaluationError"):
        raise ActionRefused(CONTAIN_NOT_BOUND)
    raise ActionRefused(RIGHTS_UNKNOWN)


def _check_controller(found: object, kind: str, named: OrderObject | None, *, let_go: bool) -> None:
    """The ``apps`` ``kind`` that controls ``found`` is ``named``, or neither exists. With
    ``let_go`` (a release) ``found`` may have no controller any more."""
    controller = controller_of(found)
    if controller is None and let_go:
        return
    actual = None
    if controller is not None:
        api, found_kind, name, uid = controller
        if found_kind == kind and api.split("/")[0] == "apps":
            actual = (name, uid)
    if actual != (None if named is None else (named.name, named.uid)):
        raise ActionRefused(SCOPE_MISMATCH)


def _present(read: Callable[[str], dict[str, Any]], part: str) -> dict[str, Any] | None:
    """``part`` as read, or None when the API no longer has it."""
    try:
        return read(part)
    except ObjectGone:
        return None


def _check_scope(
    read: Callable[[str], dict[str, Any]],
    scope: OrderScope,
    isolation: OrderIsolation,
    *,
    release: bool,
) -> None:
    pod = _present(read, PART_POD)
    if pod is not None:
        _check_controller(pod, "ReplicaSet", scope.replicaset, let_go=release)
    if scope.replicaset is None:
        return
    owner = _present if release else lambda read, part: read(part)
    replicaset = owner(read, PART_REPLICASET)
    if replicaset is not None:
        _check_controller(replicaset, "Deployment", scope.deployment, let_go=release)
    if isolation.form == WIDE and replicaset is not None:
        labels = metadata_of(replicaset).get("labels")
        if type(labels) is not dict or labels.get(TEMPLATE_HASH_LABEL) != isolation.hash:
            raise ActionRefused(SCOPE_MISMATCH)
    if scope.deployment is None:
        return
    owner(read, PART_DEPLOYMENT)
    if scope.hpa is None:
        return
    hpa = _present(read, PART_HPA)
    if hpa is not None and not scales_deployment(hpa, scope.deployment.name):
        raise ActionRefused(SCOPE_MISMATCH)


class ScopedCluster:
    """What a hook gets instead of a client. See the module.

    Its attributes are the checked calls themselves, and what the order says of Flux: there is no unchecked one to reach."""

    __slots__ = (
        "_attach_stopper",
        "_declared",
        "_isolate",
        "_isolation_held",
        "_read",
        "_release_isolation",
        "_write",
    )

    def __init__(
        self,
        client: ContainClient,
        order: Order,
        proceed: Callable[[bool], None],
        landed: Callable[[], None],
        refused: Callable[[Exception], None],
    ) -> None:
        scope, isolation = order.scope, order.isolation
        if scope is None or isolation is None:
            raise ValueError("the order names no scope")
        self._declared = scope.gitops
        namespace = order.target.namespace
        objects: dict[str, tuple[str, OrderObject]] = {
            PART_POD: (pod_path(namespace, scope.pod.name), scope.pod)
        }
        if scope.replicaset is not None:
            name = scope.replicaset.name
            objects[PART_REPLICASET] = (apps_path(namespace, "replicasets", name), scope.replicaset)
        if scope.deployment is not None:
            name = scope.deployment.name
            objects[PART_DEPLOYMENT] = (apps_path(namespace, "deployments", name), scope.deployment)
        if scope.hpa is not None:
            objects[PART_HPA] = (f"{hpas_path(namespace)}/{scope.hpa.name}", scope.hpa)
        release = order.release is not None
        checked = False
        failure: Exception | None = None  # of the checks: final

        def fetch(part: str) -> dict[str, Any]:
            path, named = objects[part]
            proceed(False)  # right before the call
            try:
                found = client.get(path)
            except NotFound:
                raise ObjectGone(part, "GET") from None
            metadata = metadata_of(found)
            if (metadata.get("name"), metadata.get("uid")) != (named.name, named.uid):
                if release and metadata.get("name") == named.name:
                    raise ObjectGone(part, "GET")  # replaced: what was applied went with it
                raise ActionRefused(TARGET_RECREATED if part == PART_POD else SCOPE_MISMATCH)
            return found

        def check(part: str) -> None:
            nonlocal checked, failure
            if part not in objects:
                raise ActionRefused(NOT_IN_SCOPE)
            if failure is not None:
                raise failure
            if checked:
                return
            try:
                proceed(False)
                _check_rights(client, namespace, scope.pod.name)
                _check_scope(fetch, scope, isolation, release=release)
            except ScopeRefused:  # an answer that is not shaped as the object
                failure = ActionRefused(MALFORMED)
            except Exception as exc:  # noqa: BLE001 - whatever it was, nothing is written
                failure = exc
            if failure is not None:
                refused(failure)
                raise failure
            checked = True

        def read(part: str) -> dict[str, Any]:
            try:
                check(part)
                return fetch(part)
            except ScopeRefused:
                malformed = ActionRefused(MALFORMED)
                refused(malformed)
                raise malformed from None
            except ActionRefused as exc:
                refused(exc)
                raise

        def sent(call: Callable[[], dict[str, Any]], *, conflict_refused: bool = True) -> Any:
            """A write: told to ``landed`` unless the API refused it (rules 5 and 6)."""
            proceed(True)  # right before the call
            try:
                result = call()
            except ApiError as exc:
                if not refused_by_api(exc):
                    landed()
                elif conflict_refused or not isinstance(exc, Conflict):
                    refused(exc)  # the API refused it: this write changed nothing
                raise
            except BaseException:
                landed()
                raise
            landed()
            return result

        def write(part: str, ops: Ops) -> dict[str, Any]:
            _check_ops(ops)
            try:
                check(part)
            except ActionRefused as exc:
                refused(exc)
                raise
            path, named = objects[part]
            body: Ops = [{"op": "test", "path": "/metadata/uid", "value": named.uid}, *ops]
            try:
                result: dict[str, Any] = sent(lambda: client.patch(path, body))
            except NotFound:
                raise ObjectGone(part, "PATCH") from None
            return result

        # Attempts 1 to 3: suspend.MAX_ATTEMPTS, and the policy's bound (which this module, imported
        # by suspend, cannot import).
        verbs = "cont" if release else "stop"
        stopper = re.compile(rf"^br-{verbs}-" + re.escape(order.session_id) + r"-[1-3]$")

        def attach_stopper(container: dict[str, Any]) -> dict[str, Any]:
            name = container.get("name") if type(container) is dict else None
            try:
                if type(name) is not str or not stopper.fullmatch(name):
                    raise ActionRefused(NOT_IN_SCOPE)
                check(PART_POD)
                found = fetch(PART_POD)  # its uid, right before the patch
            except ScopeRefused:
                malformed = ActionRefused(MALFORMED)
                refused(malformed)
                raise malformed from None
            except ActionRefused as exc:
                refused(exc)
                raise
            existing = _dict(found.get("spec")).get("ephemeralContainers")
            if type(existing) is list:
                add: dict[str, object] = {
                    "op": "add",
                    "path": "/spec/ephemeralContainers/-",
                    "value": copy.deepcopy(container),
                }
            else:
                add = {
                    "op": "add",
                    "path": "/spec/ephemeralContainers",
                    "value": [copy.deepcopy(container)],
                }
            body: Ops = [{"op": "test", "path": "/metadata/uid", "value": scope.pod.uid}, add]
            path = objects[PART_POD][0] + "/ephemeralcontainers"
            try:
                result: dict[str, Any] = sent(lambda: client.patch(path, body))
            except NotFound:
                raise ObjectGone(PART_POD, "PATCH") from None
            return result

        def isolate() -> str:
            wanted = isolation_policy(order.session_id, namespace, isolation)
            try:
                check(PART_POD)
                fetch(PART_POD)  # the wide form acts on creation: the pod's uid right before it
            except ScopeRefused:
                malformed = ActionRefused(MALFORMED)
                refused(malformed)
                raise malformed from None
            except ActionRefused as exc:
                refused(exc)
                raise
            collection = policies_path(namespace)
            try:
                sent(lambda: client.create(collection, wanted), conflict_refused=False)
            except Conflict:  # one is there already: its own if identical, never overwritten
                proceed(False)
                found = client.get(f"{collection}/{policy_name(order.session_id)}")
                if not same_policy(found, wanted):
                    differs = ActionRefused(ISOLATION_POLICY_DIFFERS)
                    refused(differs)
                    raise differs from None
                return "present"
            return "created"

        def isolation_held() -> bool:
            wanted = isolation_policy(order.session_id, namespace, isolation)
            check(PART_POD)  # done by then: the order's scope was checked before any write
            proceed(False)
            try:
                found = client.get(f"{policies_path(namespace)}/{policy_name(order.session_id)}")
            except NotFound:
                return False
            return same_policy(found, wanted)

        def release_isolation() -> str:
            wanted = isolation_policy(order.session_id, namespace, isolation)
            path = f"{policies_path(namespace)}/{policy_name(order.session_id)}"
            try:
                if not release:
                    raise ActionRefused(NOT_IN_SCOPE)
                check(PART_POD)
            except ActionRefused as exc:
                refused(exc)
                raise
            proceed(False)
            try:
                found = client.get(path)
            except NotFound:
                return "absent"
            uid = _dict(found.get("metadata")).get("uid")
            if not same_policy(found, wanted) or type(uid) is not str or not uid:
                return "differs"

            def delete() -> dict[str, Any]:
                try:
                    return client.delete(path, uid=uid)
                except NotFound:  # someone else's delete came first
                    return {}

            try:
                sent(delete)
            except KubeError as exc:
                if refused_by_api(exc):
                    raise
            proceed(False)
            try:
                client.get(path)
            except NotFound:
                return "released"
            except KubeError:
                pass
            return "unverified"

        self._isolate = isolate
        self._release_isolation = release_isolation
        self._isolation_held = isolation_held
        self._attach_stopper = attach_stopper
        self._read = read
        self._write = write

    def declared_flux(self, pin: str) -> bool:
        """Whether the grant declared, before the action, that Flux manages the object of ``pin``."""
        return pin in self._declared

    def read_pod(self) -> dict[str, Any]:
        return self._read(PART_POD)

    def read_replicaset(self) -> dict[str, Any]:
        return self._read(PART_REPLICASET)

    def read_deployment(self) -> dict[str, Any]:
        return self._read(PART_DEPLOYMENT)

    def read_hpa(self) -> dict[str, Any]:
        return self._read(PART_HPA)

    def patch_pod(self, ops: Ops) -> dict[str, Any]:
        """A JSON patch of the target pod, after a test of its uid."""
        return self._write(PART_POD, ops)

    def patch_deployment(self, ops: Ops) -> dict[str, Any]:
        """A JSON patch of the Deployment the order names, after a test of its uid."""
        return self._write(PART_DEPLOYMENT, ops)

    def patch_hpa(self, ops: Ops) -> dict[str, Any]:
        """A JSON patch of the HPA the order names, after a test of its uid."""
        return self._write(PART_HPA, ops)

    def attach_stopper(self, container: dict[str, Any]) -> dict[str, Any]:
        """Add ``container`` to the target pod's ephemeral containers (``k8s.suspend``): one JSON
        patch of ``pods/ephemeralcontainers`` after a read and a test of the pod's uid. Only a
        stopper of the order's session, ``br-stop-<session>-<n>``, or ``br-cont-<session>-<n>`` in
        a release, else ``not_in_scope`` with nothing written; ``bladerunner-stopper-attach`` admits only the
        rest of its shape."""
        return self._attach_stopper(container)

    def isolate(self) -> str:
        """Create the session's isolation policy in the order's form (``k8s.isolate``), after a
        read of the target pod's uid: ``created``, or ``present`` if an identical one of its own
        is there. Another policy under that name is ``isolation_policy_differs``, never
        overwritten. The object is built here: the hook chooses neither its name nor its spec."""
        return self._isolate()

    def isolation_held(self) -> bool:
        """Read the session's isolation policy back: True when it is there as the order's form
        builds it, False when it is not there or is another. A failed read raises."""
        return self._isolation_held()

    def release_isolation(self) -> str:
        """Delete the session's isolation policy, in a release only (``not_in_scope`` otherwise):
        ``absent`` if it is not there, ``differs`` (and left) if another is under its name,
        ``released`` once a read after the delete, by the uid read before it, says it is gone, and
        ``unverified`` if none does. A failed first read, or a refused delete, raises."""
        return self._release_isolation()
