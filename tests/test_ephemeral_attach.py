# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Attaching the sensor when a session opens (TASK-014, E7): the controller reads the target pod,
builds the uid-tested patch and sends it on ``pods/ephemeralcontainers``. The session's observe
Role is granted by the granter from its own thread, so a refusal (403) is tried again for a
bounded time; every other failure is a fixed code, and nothing is half attached."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.k8s import ephemeral
from bladerunner.k8s.client import ApiError, Forbidden, NotFound, TransportError, Unprocessable

SID = "hs-0123456789abcdef"
IMAGE = "bladerunner-pod-sensor@sha256:" + "ab" * 32
POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"
PATCH_PATH = POD_PATH + "/ephemeralcontainers"
UID = "1f2e3d4c-0000-4000-8000-000000000001"


NS_PATH = "/api/v1/namespaces/agents"
RESTRICTED = {
    "metadata": {"name": "agents", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}
}


ATTACHED = ("agent", UID, {})  # a pod with no labels
RUNTIME = {"linux": {"uid": 10001, "gid": 10001, "supplementalGroups": [10001]}}


def _pod(**spec: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "runAsNonRoot": True},
        "containers": [
            {"name": "agent", "image": "agent@sha256:" + "c" * 64},
            {"name": "side", "image": "side@sha256:" + "d" * 64},
        ],
    }
    base.update(spec)
    running = {"state": {"running": {}}, "user": RUNTIME}  # as the kubelet reports who runs
    names = [c["name"] for c in base["containers"] if isinstance(c, dict)]
    return {
        "metadata": {"name": "agent-0", "uid": UID},
        "spec": base,
        "status": {"containerStatuses": [{"name": name, **running} for name in names]},
    }


class Api:
    """The API as the controller sees it: the pod, then the answers to each patch in turn."""

    def __init__(self, pod: Any, *patches: Any, namespace: Any = RESTRICTED) -> None:
        self.pod = pod
        self.namespace = namespace
        self.patches = list(patches)
        self.calls: list[tuple[str, str, Any]] = []

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        self.calls.append(("GET", path, query))
        if path == NS_PATH:
            if isinstance(self.namespace, BaseException):
                raise self.namespace
            return dict(self.namespace)
        if isinstance(self.pod, BaseException):
            raise self.pod
        return dict(self.pod)

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        answer = self.patches.pop(0) if self.patches else {}
        if isinstance(answer, BaseException):
            raise answer
        return dict(answer)


class Time:
    def __init__(self) -> None:
        self.now = 0.0
        self.pauses: list[float] = []

    def clock(self) -> float:
        return self.now

    def pause(self, seconds: float) -> None:
        self.pauses.append(seconds)
        self.now += seconds


def _attach(api: Api, time: Time | None = None, wait_s: float = 10.0) -> ephemeral.Attached:
    time = time or Time()
    return ephemeral.attach(
        api,
        "agents",
        "agent-0",
        session_id=SID,
        image=IMAGE,
        wait_s=wait_s,
        pause=time.pause,
        clock=time.clock,
    )


def test_the_target_pod_is_read_then_the_uid_tested_patch_is_sent() -> None:
    api = Api(_pod())
    assert _attach(api).target_container == "agent"  # the pod's first container
    assert [(m, p) for m, p, _ in api.calls] == [
        ("GET", POD_PATH),
        ("GET", NS_PATH),
        ("PATCH", PATCH_PATH),
        ("GET", POD_PATH),  # who runs, once it is attached
    ]
    ops = api.calls[2][2]
    assert ops == ephemeral.attach_patch(
        _pod(), session_id=SID, image=IMAGE, target_container="agent"
    )
    assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}


def test_attach_returns_the_uid_its_patch_tested() -> None:
    """H5: the uid is the one the patch's ``test`` op carries, never one read afterwards: the API
    attached to that pod or to none."""
    api = Api(_pod())
    attached = _attach(api)
    assert attached == ephemeral.Attached("agent", UID, {})
    assert attached.pod_uid == api.calls[2][2][0]["value"]


def test_a_refusal_while_the_grant_is_on_its_way_is_tried_again() -> None:
    time = Time()
    api = Api(_pod(), Forbidden(403, "PATCH"), Forbidden(403, "PATCH"), {})
    assert _attach(api, time) == ATTACHED
    assert [m for m, _, _ in api.calls] == ["GET", "GET", "PATCH", "PATCH", "PATCH", "GET"]
    assert time.pauses and all(0 < p <= ephemeral.ATTACH_RETRY_S for p in time.pauses)


def test_a_refusal_that_outlasts_the_wait_is_a_code() -> None:
    time = Time()
    api = Api(_pod(), *[Forbidden(403, "PATCH")] * 100)
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api, time, wait_s=3.0)
    assert refused.value.code == ephemeral.REFUSED_FORBIDDEN
    assert time.now <= 3.0 + ephemeral.ATTACH_RETRY_S


@pytest.mark.parametrize(
    ("pod", "patch", "code"),
    [
        (NotFound(404, "GET"), None, ephemeral.REFUSED_NOT_FOUND),
        (TransportError("GET failed"), None, ephemeral.REFUSED_FAILED),
        (_pod(), Unprocessable(422, "PATCH"), ephemeral.REFUSED_INVALID),
        (_pod(), NotFound(404, "PATCH"), ephemeral.REFUSED_NOT_FOUND),
        (_pod(), ApiError(500, "PATCH"), ephemeral.REFUSED_FAILED),
        (_pod(), TransportError("PATCH failed"), ephemeral.REFUSED_FAILED),
    ],
)
def test_every_other_failure_is_a_fixed_code(pod: Any, patch: Any, code: str) -> None:
    api = Api(pod, *([patch] if patch is not None else []))
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api)
    assert refused.value.code == code


def test_no_patch_is_sent_to_a_host_network_pod() -> None:
    api = Api(_pod(hostNetwork=True))
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api)
    assert refused.value.code == "target_shares_host_namespaces"
    assert not isinstance(refused.value, ephemeral.SensorLeft)
    assert [m for m, _, _ in api.calls] == ["GET"]


def test_a_pod_whose_runtime_identity_is_refused_is_never_patched() -> None:
    pod = _pod()
    del pod["status"]["containerStatuses"][1]["user"]
    api = Api(pod)
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api)
    assert refused.value.code == "target_identity_unknown"
    assert [m for m, _, _ in api.calls] == ["GET"]


def test_a_pod_the_patch_refuses_is_never_patched() -> None:
    api = Api(_pod(securityContext={"runAsUser": 61000}))
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api)
    assert refused.value.code == ephemeral.REFUSED_SENSOR_UID
    assert [m for m, _, _ in api.calls] == ["GET"]


@pytest.mark.parametrize("pod", [{}, {"spec": {"containers": []}}, {"spec": {"containers": "x"}}])
def test_a_pod_without_a_container_is_refused(pod: Any) -> None:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(Api({"metadata": {"uid": UID}, **pod}))
    assert refused.value.code == ephemeral.REFUSED_NO_TARGET


def test_the_wait_must_be_positive() -> None:
    with pytest.raises(ValueError):
        _attach(Api(_pod()), wait_s=0)


# --- the sensor container's state, from the pod's status --------------------------------------------


def _status(*statuses: Any) -> dict[str, Any]:
    return {"status": {"ephemeralContainerStatuses": list(statuses)}}


@pytest.mark.parametrize(
    ("pod", "terminated"),
    [
        (_status({"name": f"br-sensor-{SID}", "state": {"terminated": {"exitCode": 137}}}), True),
        (_status({"name": f"br-sensor-{SID}", "state": {"running": {}}}), False),
        (_status({"name": f"br-sensor-{SID}", "state": {"waiting": {}}}), False),
        (_status({"name": "br-sensor-hs-ffffffffffffffff", "state": {"terminated": {}}}), False),
        (_status("not a status", {"name": f"br-sensor-{SID}", "state": "x"}), False),
        ({"status": {"ephemeralContainerStatuses": "x"}}, False),
        ({"status": "x"}, False),
        ({}, False),
    ],
)
def test_the_sensor_is_terminated_only_when_its_own_status_says_so(
    pod: Any, terminated: bool
) -> None:
    assert ephemeral.sensor_terminated(pod, SID) is terminated


def test_the_pod_path_is_checked() -> None:
    assert ephemeral.pod_path("agents", "agent-0") == POD_PATH
    with pytest.raises(ValueError):
        ephemeral.pod_path("Agents", "agent-0")


# --- an extension's sensor, and a patch whose answer was lost ----------------------


def test_an_extensions_sensor_is_attached_and_its_state_read_by_its_own_name() -> None:
    api = Api(_pod())
    assert (
        ephemeral.attach(
            api, "agents", "agent-0", session_id=SID, image=IMAGE, wait_s=1.0, generation=2
        ).target_container
        == "agent"
    )
    assert api.calls[2][2][1]["value"][0]["name"] == f"br-sensor-{SID}-2"
    pod = _status(
        {"name": f"br-sensor-{SID}", "state": {"terminated": {}}},
        {"name": f"br-sensor-{SID}-2", "state": {"running": {}}},
    )
    assert ephemeral.sensor_terminated(pod, SID) is True
    assert ephemeral.sensor_terminated(pod, SID, 2) is False


def _sensor(name: str, **changes: Any) -> dict[str, Any]:
    """The sensor's container as the API gives it back: what was sent and the API's defaults."""
    sent = ephemeral.sensor_container(session_id=SID, image=IMAGE, target_container="agent")
    defaults = {
        "resources": {},
        "terminationMessagePath": "/dev/termination-log",
        "terminationMessagePolicy": "File",
    }
    return {**sent, **defaults, "name": name, **changes}


def _with_sensor(name: str, **changes: Any) -> dict[str, Any]:
    pod = _pod()
    pod["spec"]["ephemeralContainers"] = [_sensor(name, **changes)]
    return pod


class LostAnswer(Api):
    """The patch reached the API, which applied it, but its answer was lost; then the pod."""

    def __init__(self, after: Any) -> None:
        super().__init__(_pod(), TransportError("PATCH: connection reset"))
        self.after = after

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        if any(m == "PATCH" for m, _, _ in self.calls):
            self.calls.append(("GET", path, query))
            if isinstance(self.after, BaseException):
                raise self.after
            return dict(self.after)
        return super().get(path, query)


def test_a_patch_whose_answer_was_lost_is_checked_on_the_pod() -> None:
    api = LostAnswer(_with_sensor(f"br-sensor-{SID}"))
    assert _attach(api) == ATTACHED  # it was applied: the sensor runs, so it is attached
    assert [m for m, _, _ in api.calls] == ["GET", "GET", "PATCH", "GET", "GET"]


def test_a_lost_answer_with_no_sensor_on_the_pod_is_a_failure() -> None:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(LostAnswer(_with_sensor(f"br-sensor-{SID}-1")))
    assert refused.value.code == ephemeral.REFUSED_FAILED


@pytest.mark.parametrize("uid", ["1f2e3d4c-0000-4000-8000-000000000002", None])
def test_a_lost_answer_is_not_confirmed_by_another_pod(uid: str | None) -> None:
    """A pod made again under the same name is not the one the patch tested, whatever it holds."""
    after = _with_sensor(f"br-sensor-{SID}")
    after["metadata"] = {"name": "agent-0", **({"uid": uid} if uid else {})}
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(LostAnswer(after))
    assert refused.value.code == ephemeral.REFUSED_FAILED


def test_a_lost_answer_that_cannot_be_checked_is_unconfirmed() -> None:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(LostAnswer(TransportError("GET failed")))
    assert refused.value.code == ephemeral.REFUSED_UNCONFIRMED == "attach_unconfirmed"


# --- the target namespace enforces the restricted Pod Security Standard -------------


@pytest.mark.parametrize(
    ("namespace", "code"),
    [
        ({"metadata": {"name": "agents"}}, "target_uid_unsafe"),
        ({"metadata": {"name": "agents", "labels": "x"}}, "target_uid_unsafe"),
        (
            {"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "baseline"}}},
            "target_uid_unsafe",
        ),
        (
            {"metadata": {"labels": {"pod-security.kubernetes.io/warn": "restricted"}}},
            "target_uid_unsafe",
        ),
        (Forbidden(403, "GET"), "target_uid_unsafe"),  # it cannot be verified
        (NotFound(404, "GET"), "target_uid_unsafe"),
        (TransportError("GET failed"), ephemeral.REFUSED_FAILED),
    ],
)
def test_a_namespace_that_does_not_enforce_restricted_is_refused(namespace: Any, code: str) -> None:
    """A root agent with the default capabilities could take the sensor's uid (setuid) and
    silence and impersonate it: the target namespace must enforce the restricted Pod Security
    Standard, read as the controller sees it; nothing is patched otherwise."""
    api = Api(_pod(), namespace=namespace)
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api)
    assert refused.value.code == code
    assert [m for m, _, _ in api.calls] == ["GET", "GET"]


def test_the_attach_waits_through_the_grants_first_retries() -> None:
    """W5: a lost observe grant is sent again with a backoff from 0.5 s doubling; the attach's
    wait covers its first five tries (0.5 + 1 + 2 + 4 + 8 s after the first)."""
    from bladerunner.policy import grants

    tries, delay, waited = 0, grants.FIRST_BACKOFF_S, 0.0
    while tries < 5:
        waited, delay, tries = waited + delay, min(2 * delay, grants.MAX_BACKOFF_S), tries + 1
    assert ephemeral.ATTACH_WAIT_S > waited
    assert grants.GRANT_RETRY_S >= ephemeral.ATTACH_WAIT_S


# --- the identity is looked at again once the sensor is attached (security review C-m2) ------------


class Changes(Api):
    """The pod as each read finds it: the one the patch was built from, then the rest in turn."""

    def __init__(self, *pods: Any) -> None:
        super().__init__(pods[0])
        self.pods = list(pods)

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        if path != NS_PATH and len(self.pods) > 1:
            self.pod = self.pods.pop(0)
        elif path != NS_PATH:
            self.pod = self.pods[0]
        return super().get(path, query)


def _now(*, user: Any = RUNTIME, state: str = "running", image: str | None = None) -> Any:
    pod = _pod()
    pod["status"]["containerStatuses"][0] = {"name": "agent", "state": {state: {}}} | (
        {"user": user} if user else {}
    )
    if image is not None:
        pod["spec"]["containers"][0]["image"] = image
    return pod


def _code_of(api: Api, time: Time | None = None) -> str:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _attach(api, time)
    return refused.value.code


def _left(api: Api, time: Time | None = None) -> ephemeral.SensorLeft:
    with pytest.raises(ephemeral.SensorLeft) as left:
        _attach(api, time)
    assert left.value.attached == ATTACHED
    return left.value


def test_a_container_that_took_the_sensors_group_meanwhile_is_refused() -> None:
    api = Changes(
        _pod(), _now(user={"linux": {"uid": 10001, "gid": 1, "supplementalGroups": [61000]}})
    )
    left = _left(api)
    assert (left.code, left.why) == ("sensor_left_attached", ephemeral.REFUSED_SENSOR_UID)
    assert not left.later  # who runs is known, and it is not to be read


def test_an_image_changed_meanwhile_is_refused_though_its_status_is_still_the_old_one() -> None:
    api = Changes(_pod(), _now(image="evil@sha256:" + "e" * 64))
    left = _left(api)
    assert (left.code, left.why) == ("sensor_left_attached", ephemeral.REFUSED_IDENTITY_UNKNOWN)
    assert not left.later


def test_a_container_restarting_then_is_waited_for() -> None:
    time = Time()
    restarting = _now(user=None, state="waiting")
    api = Changes(_pod(), restarting, TransportError("GET failed: TimeoutError"), _pod())
    assert _attach(api, time) == ATTACHED
    assert len(time.pauses) == 2


def test_a_container_that_never_says_who_runs_is_refused_after_the_wait() -> None:
    time = Time()
    left = _left(Changes(_pod(), _now(user=None, state="waiting")), time)
    assert (left.code, left.why) == ("sensor_left_attached", ephemeral.REFUSED_IDENTITY_UNKNOWN)
    assert left.later
    assert time.now <= 10.0 + ephemeral.ATTACH_RETRY_S


def test_a_pod_that_cannot_be_read_again_is_unconfirmed() -> None:
    """The patch was answered: the sensor is there, and only who runs beside it is not known."""
    left = _left(Changes(_pod(), TransportError("GET failed: TimeoutError")))
    assert (left.code, left.why) == ("sensor_left_attached", ephemeral.REFUSED_UNCONFIRMED)
    assert left.later


@pytest.mark.parametrize("gone", [True, False])
def test_a_pod_gone_or_made_again_after_the_patch_is_not_the_target(gone: bool) -> None:
    again = _pod()
    again["metadata"]["uid"] = "1f2e3d4c-0000-4000-8000-000000000002"
    assert _code_of(Changes(_pod(), NotFound(404, "GET") if gone else again)) == (
        ephemeral.REFUSED_NOT_FOUND
    )


# --- a sensor left in the pod is confirmed later, never attached twice (security review C-I2) -----


def _placed(name: str = f"br-sensor-{SID}", **now: Any) -> dict[str, Any]:
    pod = _now(**now)
    pod["spec"]["ephemeralContainers"] = [_sensor(name)]
    return pod


def _confirm(api: Api, left: ephemeral.SensorLeft) -> ephemeral.Attached:
    return ephemeral.confirm(api, "agents", "target", left)


def _left_restarting() -> ephemeral.SensorLeft:
    return _left(Changes(_pod(), _now(user=None, state="waiting")))


def test_a_sensor_left_is_confirmed_by_one_read_and_no_patch() -> None:
    api = Changes(_placed())
    assert _confirm(api, _left_restarting()) == ATTACHED
    assert [call[0] for call in api.calls] == ["GET"]


@pytest.mark.parametrize(
    ("pod", "code", "why", "later"),
    [
        (
            _placed(user=None, state="waiting"),
            "sensor_left_attached",
            "target_identity_unknown",
            True,
        ),
        (
            _placed(image="evil@sha256:" + "e" * 64),
            "sensor_left_attached",
            "target_identity_unknown",
            False,
        ),
        (
            TransportError("GET failed: TimeoutError"),
            "sensor_left_attached",
            "attach_unconfirmed",
            True,
        ),
    ],
)
def test_a_sensor_left_that_is_still_not_confirmed_stays_left(
    pod: Any, code: str, why: str, later: bool
) -> None:
    with pytest.raises(ephemeral.SensorLeft) as again:
        _confirm(Changes(pod), _left_restarting())
    assert (again.value.code, again.value.why, again.value.later) == (code, why, later)
    assert again.value.before == _left_restarting().before  # the image it is compared with


def _made_again() -> dict[str, Any]:
    pod = _placed()
    pod["metadata"]["uid"] = "1f2e3d4c-0000-4000-8000-000000000002"
    return pod


@pytest.mark.parametrize(
    ("pod", "code"),
    [
        (NotFound(404, "GET"), "target_not_found"),
        (_made_again(), "target_not_found"),
        (_placed(f"br-sensor-{SID}-1"), "attach_failed"),  # another generation's
        (_now(), "attach_failed"),
    ],
)
def test_a_pod_without_this_sensor_confirms_nothing(pod: Any, code: str) -> None:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        _confirm(Changes(pod), _left_restarting())
    assert refused.value.code == code and not isinstance(refused.value, ephemeral.SensorLeft)


# What a container of the sensor's name can differ in from the one that was sent.
OTHER_FORMS: list[dict[str, Any]] = [
    {"image": "evil/forge:1"},
    {"image": "bladerunner-pod-sensor@sha256:" + "e" * 64},
    {"targetContainerName": "side"},
    {"targetContainerName": None},
    {"command": ["python"]},
    {"args": ["-c", "print(1)"]},
    {"env": [{"name": "A", "value": "b"}]},
    {"tty": True},
    {"securityContext": {"runAsUser": 10001}},
]


@pytest.mark.parametrize("changes", OTHER_FORMS)
def test_a_container_with_the_sensors_name_and_another_form_is_not_the_sensor(
    changes: dict[str, Any],
) -> None:
    """Security review C-m4: whoever can patch ephemeral containers could put its own in the place
    of a patch that never came, and its heartbeats would be the sensor's."""
    name = f"br-sensor-{SID}"
    with pytest.raises(ephemeral.AttachRefused) as at_once:
        _attach(LostAnswer(_with_sensor(name, **changes)))
    left = _left(LostAnswer(TransportError("GET failed: TimeoutError")))
    with pytest.raises(ephemeral.AttachRefused) as later:
        _confirm(Changes(_with_sensor(name, **changes)), left)
    for refused in (at_once, later):
        assert refused.value.code == "attach_failed"
        assert not isinstance(refused.value, ephemeral.SensorLeft)


def test_an_attach_whose_answer_was_lost_can_be_confirmed_later() -> None:
    api = LostAnswer(TransportError("GET failed: TimeoutError"))
    left = _left(api)
    assert (left.code, left.why, left.later) == ("attach_unconfirmed", "attach_unconfirmed", True)
    assert _confirm(Changes(_placed()), left) == ATTACHED
    with pytest.raises(ephemeral.SensorLeft) as unread:  # still not known to be there
        _confirm(Changes(TransportError("GET failed: TimeoutError")), left)
    assert unread.value.code == "attach_unconfirmed"
    with pytest.raises(ephemeral.AttachRefused) as refused:  # it was never applied
        _confirm(Changes(_now()), left)
    assert refused.value.code == "attach_failed"


@pytest.mark.parametrize(
    ("metadata", "known"),
    [
        ({"labels": {"app": "arena-agent"}}, {"app": "arena-agent"}),
        ({}, {}),
        ({"labels": {f"k{n}": "v" for n in range(64)}}, {f"k{n}": "v" for n in range(64)}),
        ({"labels": {f"k{n}": "v" for n in range(65)}}, None),
        ({"labels": ["app"]}, None),
        ({"labels": {"app": 1}}, None),
        (None, None),
    ],
)
def test_the_labels_are_the_ones_the_pod_had_or_unknown(metadata: Any, known: Any) -> None:
    assert ephemeral.pod_labels({"metadata": metadata}) == known


def test_the_labels_come_from_the_pod_as_it_was_before_the_patch() -> None:
    """A suspect that relabels its pod once it is hunted does not choose another pattern."""
    before, after = _pod(), _pod()
    before["metadata"]["labels"] = {"app": "arena-agent"}
    after["metadata"]["labels"] = {"app": "other"}
    assert _attach(Changes(before, after)).labels == {"app": "arena-agent"}
