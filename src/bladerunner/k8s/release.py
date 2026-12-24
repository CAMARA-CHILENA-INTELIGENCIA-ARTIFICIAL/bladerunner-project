# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The steps of ``release_containment`` (ADR-016 item 9), for ``k8s.actuator.ContainActuator``.

``release_steps`` runs ``policy.release.STEPS`` through the order's ``ScopedCluster`` and leaves
the code of each step in ``notes`` as it goes, so an action that is cut (a cancel, its deadline)
still says what it did. It stops at the first step that was not done: the network never opens on
an agent that was not resumed. Both pins are tried. Every step looks at the cluster first, so a
release that is repeated writes only what is left.

1. **Resume.** A ``cont`` container (``k8s.suspend``), whenever a stopper may have signalled: the
   order says so (``signal``: the evidence, a timeout and a failure code included) or the pod
   still lists a stopper of the session. Not needed if a ``cont`` of the session ended with exit 0
   and began after the end of every stopper; one that still runs is waited for, never doubled.
   There are ``MAX_ATTEMPTS`` of them in a session: then ``release_cont_budget_exhausted``, and a
   person resumes the agent by replacing the pod (runbook). The admission of the container needs
   the quarantine label: it is put back if someone removed it, and a pod that carries another
   session's is not touched (``resume_refused``). After exit 0 the pod is read again: a stopper
   that has not ended, or that ended after the resume began, may signal or have signalled later,
   so the step is not done.
   ``resume_sent`` is left whenever a ``cont`` of the session may have run, this one or another.
2. **Policy.** Deleted by the uid read, only if it is the one the session made, and gone when a
   read after it says so.
3. **Label.** Removed only while it names the session.
4. **Flux.** The annotation that held the pins (``k8s.gitops``), removed from both objects where
   the evidence says it is the session's, before any pin is undone. With it still there, or with
   nobody knowing whose it is, the pins are not touched.
5. **Pins.** ``k8s.pins``, with the prior values of the order, which come from the evidence, and
   the pins it may have with no answer (``uncertain``): held and with no record, those are not done.

A pod that is gone or was replaced (another uid) has nothing to resume nor a label: both steps are
``not_applicable`` and the rest goes on. A pod with a deletion under way is not released at all
(``resume_pod_terminating``), and the pod is read again right before the policy goes
(``isolation_policy_kept_pod_terminating``, or ``..._pod_unread`` when the read fails): a process
whose main thread ended can outlive the deletion, and with the pod in ``Terminating`` and the
policy gone its open connection had the whole network again (kind, 2026-12-20). The wide form
also isolates the pod's replacements, which the session's Role cannot list: their ReplicaSet must
say, for its current generation, that none of its pods is being deleted
(``isolation_policy_kept_replicas_terminating``, or ``..._replicas_unknown``). Once the pod is
gone from the API its processes had no network with the policy or without it, and the release
goes on; a person who finds the pod stuck in ``Terminating`` follows the runbook.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime
from typing import Any, Final

import bladerunner.k8s.pins as pin_verbs
import bladerunner.k8s.suspend as stopper
import bladerunner.policy.release as codes
from bladerunner.k8s.client import ApiError, Conflict, KubeError, Unprocessable
from bladerunner.k8s.contain import ObjectGone, Ops, ScopedCluster, refused_by_api
from bladerunner.policy.capability import WIDE, Order

QUARANTINE_LABEL: Final = "bladerunner.io/quarantine"
_LABELS: Final = "/metadata/labels"
_LABEL: Final = f"{_LABELS}/bladerunner.io~1quarantine"
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_POLICY: Final = {
    "absent": codes.POLICY_ABSENT,
    "differs": codes.POLICY_DIFFERS,
    "released": codes.POLICY_RELEASED,
    "unverified": codes.POLICY_UNVERIFIED,
}

Pause = Callable[[float], None]
Clock = Callable[[], float]


def release_steps(
    cluster: ScopedCluster,
    order: Order,
    notes: list[str],
    *,
    image: str,
    wait_s: float,
    pause: Pause,
    clock: Clock,
) -> bool:
    """Run the release of ``order``, leaving its codes in ``notes``; whether every step was done.
    See the module."""
    what = order.release
    assert what is not None and order.scope is not None  # nosec B101 - the order's shape

    def note(code: str) -> None:
        if code not in notes:
            notes.append(code)

    def done(code: str) -> bool:
        note(code)
        return codes.CODES[code].done

    resume = _Resume(cluster, order.session_id, notes, image, wait_s, pause, clock)
    if not done(resume.run(signal=what.signal)):
        return False
    kept = _deleting(cluster, order) if _policy_there(cluster) else None
    if kept is not None:
        note(kept)
        return False
    if not done(_policy(cluster)) or not done(_label(cluster, order.session_id)):
        return False
    if not done(_gitops(cluster, order, note)):
        return False
    deployment = f"deployment_{codes.PIN_NOT_IN_SCOPE}"
    if order.scope.deployment is not None:
        paused = None if what.deployment is None else pin_verbs.prior_of(what.deployment)
        prior = paused if type(paused) is bool else None
        deployment = pin_verbs.release_deployment(
            cluster, order.session_id, prior, note, uncertain="deployment" in what.uncertain
        )
    whole = done(deployment)
    hpa = f"hpa_{codes.PIN_NOT_IN_SCOPE}"
    if order.scope.hpa is not None:
        policies = None if what.hpa is None else pin_verbs.prior_of(what.hpa)
        before = policies if type(policies) is dict else None
        hpa = pin_verbs.release_hpa(
            cluster, order.session_id, before, note, uncertain="hpa" in what.uncertain
        )
    return done(hpa) and whole


def _dict(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _terminating(pod: dict[str, Any]) -> bool:
    return _dict(pod.get("metadata")).get("deletionTimestamp") is not None


def _policy_there(cluster: ScopedCluster) -> bool:
    """Whether the session's policy is still there to be kept: one removed by hand, or another
    under its name (``differs``, which the policy's step leaves), has nothing to keep, and the
    release goes on to the other steps. A failed read counts as there."""
    try:
        return cluster.isolation_held()
    except KubeError:
        return True


def _deleting(cluster: ScopedCluster, order: Order) -> str | None:
    """Why the policy is kept, read right before it goes: the pod's deletion began, or the pod
    could not be read; with the wide form, also a replacement that may be being deleted. None
    when nothing the policy isolates is known to be in ``Terminating``."""
    try:
        pod: dict[str, Any] | None = cluster.read_pod()
    except ObjectGone:
        pod = None
    except KubeError:
        return codes.POLICY_KEPT_UNREAD
    if pod is not None and _terminating(pod):
        return codes.POLICY_KEPT_TERMINATING
    if order.isolation is None or order.isolation.form != WIDE:
        return None
    return _replacements(cluster, order)


def _replacements(cluster: ScopedCluster, order: Order) -> str | None:
    """The wide form's selector takes every pod of the template hash, which the session's Role
    cannot list: its ReplicaSet's own count of the pods being deleted, written for its current
    generation, must be 0. A ReplicaSet that is gone, unread or silent keeps the policy: its pods
    may still be being deleted (the runbook says how a person checks them)."""
    if order.scope is None or order.scope.replicaset is None:
        return codes.POLICY_KEPT_REPLICAS_UNKNOWN
    try:
        found = cluster.read_replicaset()
    except KubeError:  # ObjectGone included
        return codes.POLICY_KEPT_REPLICAS_UNKNOWN
    generation = _dict(found.get("metadata")).get("generation")
    status = _dict(found.get("status"))
    observed, terminating = status.get("observedGeneration"), status.get("terminatingReplicas")
    if type(generation) is not int or observed != generation or type(observed) is not int:
        return codes.POLICY_KEPT_REPLICAS_UNKNOWN
    if type(terminating) is not int or terminating < 0:
        return codes.POLICY_KEPT_REPLICAS_UNKNOWN
    return codes.POLICY_KEPT_REPLICAS_TERMINATING if terminating else None


# --- the resume ------------------------------------------------------------------------------


def _when(state: dict[str, Any], key: str) -> datetime | None:
    """A time of a container that ended, or None when the status does not say."""
    text = _dict(state.get("terminated")).get(key)
    try:
        return datetime.fromisoformat(text) if type(text) is str else None
    except ValueError:
        return None


def _later(first: datetime | None, second: datetime | None) -> bool:
    """Whether ``second`` is after ``first``; a time nobody knows is not."""
    try:
        return first is not None and second is not None and second > first
    except TypeError:  # one with a zone and one without
        return False


class _Resume:
    """The first step. See the module."""

    def __init__(
        self,
        cluster: ScopedCluster,
        session_id: str,
        notes: list[str],
        image: str,
        wait_s: float,
        pause: Pause,
        clock: Clock,
    ) -> None:
        self._cluster = cluster
        self._session = session_id
        self._notes = notes
        self._image = image
        self._wait_s = wait_s
        self._pause = pause
        self._clock = clock

    def run(self, *, signal: bool) -> str:
        try:
            return self._run(signal)
        except ObjectGone:  # of the pod, or the pod of this name is another one
            return codes.RESUME_NOT_APPLICABLE

    def _ours(self, states: dict[str, dict[str, Any]], action: str) -> dict[str, dict[str, Any]]:
        return {n: s for n, s in states.items() if n.startswith(f"br-{action}-{self._session}-")}

    def _run(self, signal: bool) -> str:
        pod = self._cluster.read_pod()
        if _terminating(pod):  # whatever its phase: a process of it may outlive it
            return codes.RESUME_POD_TERMINATING
        if _dict(pod.get("status")).get("phase") in stopper.ENDED_PHASES:
            return codes.RESUME_NOT_APPLICABLE
        conts = self._ours(stopper.ephemeral_states(pod), stopper.CONT)
        if conts:
            self._sent()  # of an earlier release: the suspension is not said to hold
        live = [name for name, state in conts.items() if not stopper.has_ended(state)]
        if live:
            waited = self._wait(lambda found: self._ended(found, live))
            if waited is None:
                return codes.RESUME_NOT_DONE
            pod = waited
            if _dict(pod.get("status")).get("phase") in stopper.ENDED_PHASES:
                return codes.RESUME_NOT_APPLICABLE
            conts = self._ours(stopper.ephemeral_states(pod), stopper.CONT)
        stops = self._ours(stopper.ephemeral_states(pod), stopper.STOP)
        if not signal and not stops:
            return codes.RESUME_NOT_NEEDED
        if any(self._resumed(pod, name) for name in conts):
            return codes.RESUME_NOT_NEEDED
        numbers = [int(name.rpartition("-")[2]) for name in conts if name[-1].isdigit()]
        attempt = max(numbers, default=0) + 1
        if attempt > stopper.MAX_ATTEMPTS:
            return codes.BUDGET_EXHAUSTED
        return self._resume(pod, attempt)

    def _resume(self, pod: dict[str, Any], attempt: int) -> str:
        target = stopper.resume_target(pod)
        if target is None or not self._labelled(pod):
            return codes.RESUME_REFUSED
        name, uid, gid = target
        container = stopper.stopper_container(
            session_id=self._session,
            action=stopper.CONT,
            attempt=attempt,
            image=self._image,
            target_container=name,
            uid=uid,
            gid=gid,
        )
        said = codes.RESUME_SENT in self._notes
        self._sent()  # before the call: one that is cut half way may have been sent
        result = stopper.run_stopper(
            self._cluster, container, wait_s=self._wait_s, pause=self._pause, clock=self._clock
        )
        if result in (stopper.SUSPEND_ATTACH_REFUSED, stopper.SUSPEND_NOT_APPLICABLE) and not said:
            self._notes.remove(codes.RESUME_SENT)  # the API refused it: nothing ran
        if result == stopper.SUSPEND_ATTACH_REFUSED:
            return codes.RESUME_REFUSED
        if result in (stopper.SUSPEND_NOT_APPLICABLE, stopper.SUSPEND_STOPPER_TARGET_GONE):
            return codes.RESUME_NOT_APPLICABLE
        if result != stopper.EXIT_OK:
            return codes.RESUME_NOT_DONE
        after = self._wait(lambda found: self._counts(result, found) != codes.STOPPER_LIVE)
        if after is None:
            return codes.STOPPER_LIVE
        if not self._resumed(after, str(container["name"])):
            return codes.RESUME_NOT_DONE
        return codes.RESUME_UNVERIFIED

    @staticmethod
    def _counts(result: int | str, pod: dict[str, Any]) -> str:
        return stopper.resume_outcome(result, pod)

    @staticmethod
    def _ended(pod: dict[str, Any], names: list[str]) -> bool:
        states = stopper.ephemeral_states(pod)
        return all(stopper.has_ended(states.get(name, {})) for name in names)

    def _resumed(self, pod: dict[str, Any], name: str) -> bool:
        """Whether the ``cont`` of that name ended with exit 0 and began after the end of every
        stopper of the session: in the same second, nobody can say."""
        states = stopper.ephemeral_states(pod)
        state = states.get(name, {})
        if _dict(state.get("terminated")).get("exitCode") != stopper.EXIT_OK:
            return False
        began = _when(state, "startedAt")
        stops = self._ours(states, stopper.STOP).values()
        return all(
            stopper.signalled_nothing(stop) or _later(_when(stop, "finishedAt"), began)
            for stop in stops
        )

    def _sent(self) -> None:
        if codes.RESUME_SENT not in self._notes:
            self._notes.append(codes.RESUME_SENT)

    def _wait(self, ready: Callable[[dict[str, Any]], bool]) -> dict[str, Any] | None:
        """The pod once ``ready`` says so of it, or None after ``wait_s`` or a failed read."""
        deadline = self._clock() + self._wait_s
        while True:
            try:
                pod = self._cluster.read_pod()
            except ObjectGone:
                raise
            except KubeError:
                return None
            if ready(pod):
                return pod
            left = deadline - self._clock()
            if left <= 0:
                return None
            self._pause(min(stopper.STOPPER_POLL_S, left))

    def _labelled(self, pod: dict[str, Any]) -> bool:
        """The session's quarantine label on the pod, put back if someone removed or changed it,
        but for another session's: the admission of the resume requires it."""
        labels = _dict(pod.get("metadata")).get("labels")
        held = _dict(labels).get(QUARANTINE_LABEL)
        if held == self._session:
            return True
        if type(held) is str and _SESSION_ID.fullmatch(held):
            return False
        ops: Ops
        if type(labels) is dict:
            ops = [
                {"op": "test", "path": _LABEL, "value": held},
                {"op": "add", "path": _LABEL, "value": self._session},
            ]
        else:
            ops = [
                {"op": "test", "path": _LABELS, "value": None},
                {"op": "add", "path": _LABELS, "value": {QUARANTINE_LABEL: self._session}},
            ]
        try:
            self._cluster.patch_pod(ops)
        except ObjectGone:
            raise
        except KubeError:
            return False
        self._notes.append(codes.LABEL_RESTORED)
        return True


# --- the policy and the label ----------------------------------------------------------------


def _policy(cluster: ScopedCluster) -> str:
    try:
        return _POLICY[cluster.release_isolation()]
    except KubeError:  # it could not be read, or the API refused its delete
        return codes.POLICY_FAILED


def _label(cluster: ScopedCluster, session_id: str) -> str:
    """Remove the session's quarantine label; one more look if it changed under the patch or the
    answer was lost."""
    ours: Ops = [
        {"op": "test", "path": _LABEL, "value": session_id},
        {"op": "remove", "path": _LABEL},
    ]
    tried = False
    for _ in range(2):
        try:
            held = _quarantine(cluster.read_pod())
            if held is None:
                return codes.LABEL_RELEASED if tried else codes.LABEL_ABSENT
            if held != session_id:
                return codes.LABEL_CHANGED
            tried = True
            answer = cluster.patch_pod(ours)
        except ObjectGone:
            return codes.LABEL_NOT_APPLICABLE
        except (Conflict, Unprocessable):
            tried = False
        except ApiError as exc:
            if refused_by_api(exc):
                return codes.LABEL_FAILED
        except KubeError:
            pass  # the answer was lost: the next look says
        else:
            if _quarantine(answer) is None:
                return codes.LABEL_RELEASED
    return codes.LABEL_FAILED


def _gitops(cluster: ScopedCluster, order: Order, note: Callable[[str], None]) -> str:
    """The Flux annotation of both objects of the scope: the code that weighs most, and which
    object was not done or had no annotation of ours left."""
    what, scope = order.release, order.scope
    assert what is not None and scope is not None  # nosec B101 - the order's shape
    found = [codes.GITOPS_CODES[-1]]
    for pin, owner in (("deployment", scope.deployment), ("hpa", scope.hpa)):
        if owner is None:
            continue
        # Only what the grant declared was ever annotated, so nothing is in doubt elsewhere. That is
        # fixed by the first grant of the session: its labels now say nothing (G-I1).
        doubt = pin in what.gitops_uncertain and pin in scope.gitops
        code = pin_verbs.release_gitops(cluster, pin, ours=pin in what.gitops, uncertain=doubt)
        if code in codes.GITOPS_NOT_DONE or code in codes.GITOPS_LEFT:
            note(f"{pin}_{code}")
        found.append(code)
    if what.gitops:
        note(codes.GITOPS_FIELDS_OWNED)
    return min(found, key=codes.GITOPS_CODES.index)


def _quarantine(pod: dict[str, Any]) -> object:
    return _dict(_dict(pod.get("metadata")).get("labels")).get(QUARANTINE_LABEL)
