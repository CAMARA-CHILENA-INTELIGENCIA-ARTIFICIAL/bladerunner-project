# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ephemeral sensor container and its patch (TASK-014, E3). The spec must be what the
``bladerunner-sensor-attach`` admission policy admits: the image's own entrypoint, no
environment, no mount, no terminal, the sensor user 61000, restricted. The patch starts with a
test on the pod's uid, so it cannot land on a pod recreated under the same name."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from bladerunner.hunt.session import MAX_EXTENSIONS
from bladerunner.k8s import ephemeral

SID = "hs-0123456789abcdef"
IMAGE = "bladerunner-pod-sensor@sha256:" + "ab" * 32


SAFE = {"runAsUser": 10001, "runAsGroup": 10001, "runAsNonRoot": True}  # W2: declared, not 61000


RUNTIME = {"linux": {"uid": 10001, "gid": 10001, "supplementalGroups": [10001]}}


def _status_of(name: str, **changes: Any) -> dict[str, Any]:
    """A running container as the kubelet reports it, with who its first process runs as."""
    return {"name": name, "state": {"running": {}}, "user": copy.deepcopy(RUNTIME), **changes}


def _pod(**spec: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "securityContext": dict(SAFE),
        "containers": [{"name": "agent", "image": "agent@sha256:" + "c" * 64}],
    }
    base.update(spec)
    return {
        "metadata": {"name": "agent-0", "uid": "1f2e3d4c-0000-4000-8000-000000000001"},
        "spec": base,
        "status": {"containerStatuses": [_status_of("agent")]},
    }


def _ended(pod: dict[str, Any], exit_code: int = 0) -> dict[str, Any]:
    """``pod`` with every ephemeral container of its spec terminated (W1)."""
    names = [c["name"] for c in pod["spec"].get("ephemeralContainers", [])]
    states = [{"name": n, "state": {"terminated": {"exitCode": exit_code}}} for n in names]
    return {**pod, "status": {**pod["status"], "ephemeralContainerStatuses": states}}


def _container() -> dict[str, Any]:
    return ephemeral.sensor_container(session_id=SID, image=IMAGE, target_container="agent")


def test_the_container_is_exactly_the_admitted_shape() -> None:
    assert _container() == {
        "name": f"br-sensor-{SID}",
        "image": IMAGE,
        "imagePullPolicy": "Never",
        "targetContainerName": "agent",
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 61000,
            "runAsGroup": 61000,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }


def test_the_container_has_no_command_env_mount_terminal_or_added_capability() -> None:
    container = _container()
    for key in (
        "command",
        "args",
        "workingDir",
        "env",
        "envFrom",
        "volumeMounts",
        "volumeDevices",
        "stdin",
        "stdinOnce",
        "tty",
    ):
        assert key not in container
    assert "add" not in container["securityContext"]["capabilities"]


@pytest.mark.parametrize(
    "image",
    [
        "bladerunner-pod-sensor:latest",
        "bladerunner-pod-sensor@sha256:" + "AB" * 32,
        "bladerunner-pod-sensor@sha256:abc",
        "",
    ],
)
def test_the_image_must_be_pinned_by_a_lowercase_digest(image: str) -> None:
    with pytest.raises(ValueError):
        ephemeral.sensor_container(session_id=SID, image=image, target_container="agent")


@pytest.mark.parametrize("sid", ["hs-XYZ", "hs-0123456789abcdeg", "", "br-sensor"])
def test_the_session_id_must_be_a_session_id(sid: str) -> None:
    with pytest.raises(ValueError):
        ephemeral.sensor_container(session_id=sid, image=IMAGE, target_container="agent")


def test_the_first_op_tests_the_uid_and_a_missing_list_is_added_whole() -> None:
    ops = ephemeral.attach_patch(_pod(), session_id=SID, image=IMAGE, target_container="agent")
    assert ops == [
        {"op": "test", "path": "/metadata/uid", "value": "1f2e3d4c-0000-4000-8000-000000000001"},
        {"op": "add", "path": "/spec/ephemeralContainers", "value": [_container()]},
    ]


def test_an_existing_list_gets_the_sensor_appended() -> None:
    pod = _pod(ephemeralContainers=[{"name": "debugger", "image": "x@sha256:" + "d" * 64}])
    pod["status"]["ephemeralContainerStatuses"] = [_status_of("debugger")]
    ops = ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")
    assert ops[0]["op"] == "test"
    assert ops[1] == {"op": "add", "path": "/spec/ephemeralContainers/-", "value": _container()}


def _refused(pod: dict[str, Any], target: str = "agent") -> str:
    with pytest.raises(ephemeral.AttachRefused) as info:
        ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container=target)
    return info.value.code


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.update(securityContext={"runAsUser": 61000}),
        lambda s: s.update(securityContext={"runAsGroup": 61000}),
        lambda s: s["containers"][0].update(securityContext={"runAsUser": 61000}),
        lambda s: s.update(initContainers=[{"name": "i", "securityContext": {"runAsUser": 61000}}]),
        lambda s: s.update(
            ephemeralContainers=[{"name": "e", "securityContext": {"runAsGroup": 61000}}]
        ),
    ],
)
def test_a_pod_that_runs_as_the_sensor_uid_is_refused(mutate: Any) -> None:
    pod = _pod()
    mutate(pod["spec"])
    assert _refused(pod) == ephemeral.REFUSED_SENSOR_UID == "target_runs_as_sensor_uid"


HOST_NAMESPACES = pytest.mark.parametrize("field", ["hostNetwork", "hostPID", "hostIPC"])


@HOST_NAMESPACES
@pytest.mark.parametrize("value", [True, "true", 1, 0, None])
def test_a_pod_in_the_nodes_network_pid_or_ipc_is_refused(field: str, value: Any) -> None:
    """The node's connections or processes would be read as the agent's. Only ``False`` or no
    field at all says that the pod has its own."""
    assert _refused(_pod(**{field: value})) == "target_shares_host_namespaces"


@HOST_NAMESPACES
def test_a_pod_that_says_it_has_its_own_namespaces_is_accepted(field: str) -> None:
    ephemeral.attach_patch(
        _pod(**{field: False}), session_id=SID, image=IMAGE, target_container="agent"
    )


def test_the_nodes_namespaces_are_named_before_an_unsafe_identity() -> None:
    assert _refused(_pod(hostNetwork=True, securityContext={})) == "target_shares_host_namespaces"


def test_a_pod_without_a_uid_or_the_target_container_or_with_the_sensor_already_is_refused() -> (
    None
):
    no_uid = _pod()
    del no_uid["metadata"]["uid"]
    assert _refused(no_uid) == ephemeral.REFUSED_NO_UID
    assert _refused(_pod(), target="other") == ephemeral.REFUSED_NO_TARGET
    twice = _pod(ephemeralContainers=[{"name": f"br-sensor-{SID}"}])
    assert _refused(twice) == ephemeral.REFUSED_ALREADY_ATTACHED
    assert _refused({"metadata": {"uid": "u"}, "spec": "bad"}) == ephemeral.REFUSED_NO_TARGET


def test_the_pod_passed_in_is_not_changed() -> None:
    pod = _pod()
    before = copy.deepcopy(pod)
    ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")
    assert pod == before


def test_the_subresource_path() -> None:
    assert ephemeral.ephemeral_path("agents", "agent-0") == (
        "/api/v1/namespaces/agents/pods/agent-0/ephemeralcontainers"
    )
    with pytest.raises(ValueError):
        ephemeral.ephemeral_path("Agents", "agent-0")
    with pytest.raises(ValueError):
        ephemeral.ephemeral_path("agents", "../x")


# ------------------------------------------------------------------------------------

OTHER_SID = "hs-fedcba9876543210"


def test_a_pod_hunted_before_is_accepted_for_a_new_session() -> None:
    earlier = ephemeral.sensor_container(
        session_id=OTHER_SID, image=IMAGE, target_container="agent"
    )
    pod = _ended(_pod(ephemeralContainers=[earlier]))
    ops = ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")
    assert ops[1] == {"op": "add", "path": "/spec/ephemeralContainers/-", "value": _container()}


def test_a_real_sensor_of_the_same_session_answers_already_attached() -> None:
    assert _refused(_pod(ephemeralContainers=[_container()])) == ephemeral.REFUSED_ALREADY_ATTACHED


@pytest.mark.parametrize(
    "impostor",
    [
        {"name": f"br-sensor-{OTHER_SID}", "image": "busybox@sha256:" + "e" * 64},
        {"name": "br-sensor-x", "image": IMAGE},
        {"name": "agent-debug", "image": IMAGE},
    ],
)
def test_only_an_exact_sensor_is_exempt_from_the_uid_check(impostor: dict[str, Any]) -> None:
    impostor = dict(impostor, securityContext={"runAsUser": 61000})
    assert _refused(_pod(ephemeralContainers=[impostor])) == ephemeral.REFUSED_SENSOR_UID


# --- a fresh sensor per signed extension (br-sensor-<session>-<n>) ------------------


@pytest.mark.parametrize("generation", range(1, MAX_EXTENSIONS + 1))
def test_an_extensions_sensor_is_named_with_its_number(generation: int) -> None:
    name = f"br-sensor-{SID}-{generation}"
    assert ephemeral.sensor_name(SID, generation) == name
    container = ephemeral.sensor_container(
        session_id=SID, image=IMAGE, target_container="agent", generation=generation
    )
    assert container == dict(_container(), name=name)
    assert ephemeral.parse_sensor_name(name) == (SID, generation)
    assert ephemeral.parse_sensor_name(f"br-sensor-{SID}") == (SID, 0)


@pytest.mark.parametrize("generation", [-1, MAX_EXTENSIONS + 1, True, 1.0, "1"])
def test_a_generation_past_the_extensions_is_no_sensor(generation: Any) -> None:
    with pytest.raises(ValueError):
        ephemeral.sensor_name(SID, generation)
    with pytest.raises(ValueError):
        ephemeral.sensor_container(
            session_id=SID, image=IMAGE, target_container="agent", generation=generation
        )


@pytest.mark.parametrize(
    "name",
    [
        f"br-sensor-{SID}-0",
        f"br-sensor-{SID}-{MAX_EXTENSIONS + 1}",
        f"br-sensor-{SID}-01",
        f"br-sensor-{SID}-",
        f"br-sensor-{SID}-1-1",
        "br-sensor-hs-XYZ",
        "agent",
        None,
    ],
)
def test_only_a_sensor_name_parses(name: Any) -> None:
    assert ephemeral.parse_sensor_name(name) is None


def test_an_extensions_sensor_is_attached_beside_the_first_one() -> None:
    first = _container()
    pod = _ended(_pod(ephemeralContainers=[first]))
    ops = ephemeral.attach_patch(
        pod, session_id=SID, image=IMAGE, target_container="agent", generation=1
    )
    assert ops[1]["value"]["name"] == f"br-sensor-{SID}-1"  # type: ignore[index]
    # the earlier sensors of this and other sessions, with a number or not, run as 61000 and are
    # exempt from the uid check
    other = ephemeral.sensor_container(
        session_id=OTHER_SID, image=IMAGE, target_container="agent", generation=2
    )
    second = dict(first, name=f"br-sensor-{SID}-1")
    pod = _ended(_pod(ephemeralContainers=[first, second, other]))
    ops = ephemeral.attach_patch(
        pod, session_id=SID, image=IMAGE, target_container="agent", generation=2
    )
    assert ops[1]["value"]["name"] == f"br-sensor-{SID}-2"  # type: ignore[index]
    assert (
        _refused_generation(_pod(ephemeralContainers=[first, second]), 1)
        == ephemeral.REFUSED_ALREADY_ATTACHED
    )


def _refused_generation(pod: dict[str, Any], generation: int) -> str:
    with pytest.raises(ephemeral.AttachRefused) as refused:
        ephemeral.attach_patch(
            pod, session_id=SID, image=IMAGE, target_container="agent", generation=generation
        )
    return refused.value.code


def test_a_numbered_impostor_is_not_exempt_from_the_uid_check() -> None:
    impostor = {
        "name": f"br-sensor-{SID}-9",
        "image": IMAGE,
        "securityContext": {"runAsUser": 61000},
    }
    assert _refused(_pod(ephemeralContainers=[impostor])) == ephemeral.REFUSED_SENSOR_UID


# --- one sensor per pod --------------------------------------------------------------


def _earlier(state: dict[str, Any] | None, status_name: str | None = None) -> dict[str, Any]:
    """A pod hunted before, whose sensor has ``state`` (None: no status yet)."""
    earlier = ephemeral.sensor_container(
        session_id=OTHER_SID, image=IMAGE, target_container="agent"
    )
    pod = _pod(ephemeralContainers=[earlier])
    if state is not None:
        name = status_name or earlier["name"]
        pod["status"]["ephemeralContainerStatuses"] = [{"name": name, "state": state}]
    return pod


@pytest.mark.parametrize(
    ("state", "code"),
    [
        ({"running": {"startedAt": "x"}}, "sensor_running"),
        ({"waiting": {"reason": "ContainerCreating"}}, "sensor_waiting"),
        ({"waiting": {"reason": "ErrImageNeverPull"}}, "sensor_waiting"),
        ({}, "sensor_starting"),
        (None, "sensor_starting"),
    ],
)
def test_a_pod_whose_earlier_sensor_has_not_terminated_is_refused(state: Any, code: str) -> None:
    """An ephemeral container has no resources of its own: each sensor draws on the target
    pod's memory, so a pod holds at most one sensor that has not terminated. The refusal names
    the earlier sensor's state (round 2, M4): a sensor stuck waiting needs the pod restarted."""
    assert _refused(_earlier(state)) == code
    assert code in ephemeral.REFUSED_SENSOR_LIVE


def test_the_status_of_another_container_does_not_end_a_sensor() -> None:
    pod = _earlier({"terminated": {"exitCode": 0}}, status_name="agent-debug")
    assert _refused(pod) == "sensor_starting"


def test_a_pod_whose_earlier_sensors_all_terminated_is_accepted() -> None:
    ops = ephemeral.attach_patch(
        _earlier({"terminated": {"exitCode": 137}}),
        session_id=SID,
        image=IMAGE,
        target_container="agent",
    )
    assert ops[1]["value"] == _container()


def test_an_extensions_sensor_waits_for_the_one_before_it_to_end() -> None:
    first = _container()
    running = _pod(ephemeralContainers=[first])
    running["status"]["ephemeralContainerStatuses"] = [
        {"name": first["name"], "state": {"running": {}}}
    ]
    assert _refused_generation(running, 1) == ephemeral.REFUSED_SENSOR_RUNNING
    ops = ephemeral.attach_patch(
        _ended(_pod(ephemeralContainers=[first])),
        session_id=SID,
        image=IMAGE,
        target_container="agent",
        generation=1,
    )
    assert ops[1]["value"]["name"] == f"br-sensor-{SID}-1"  # type: ignore[index]


@pytest.mark.parametrize(
    ("state", "code"),
    [
        ({"terminated": {"exitCode": 0}}, 0),
        ({"terminated": {"exitCode": 137}}, 137),
        ({"terminated": {}}, -1),
        ({"terminated": {"exitCode": "0"}}, -1),
        ({"terminated": {"exitCode": True}}, -1),
        ({"running": {}}, None),
        ({}, None),
    ],
)
def test_the_exit_code_of_a_terminated_sensor_is_read(state: Any, code: int | None) -> None:
    pod = {"status": {"ephemeralContainerStatuses": [{"name": f"br-sensor-{SID}", "state": state}]}}
    assert ephemeral.sensor_exit_code(pod, SID) == code
    assert ephemeral.sensor_exit_code(pod, SID, 1) is None


# --- the agent's identity must be declared and safe ---------------------------------


def _ctx(spec: dict[str, Any], **values: Any) -> None:
    spec["securityContext"] = {k: v for k, v in {**SAFE, **values}.items() if v is not None}


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: _ctx(s, runAsUser=None),
        lambda s: _ctx(s, runAsGroup=None),
        lambda s: _ctx(s, runAsNonRoot=None),
        lambda s: _ctx(s, runAsNonRoot=False),
        lambda s: _ctx(s, runAsUser=0),
        lambda s: _ctx(s, runAsUser="10001"),
        lambda s: s.pop("securityContext"),
        lambda s: s["containers"][0].update(securityContext={"runAsNonRoot": False}),
        lambda s: s["containers"][0].update(securityContext={"capabilities": {"add": ["KILL"]}}),
        lambda s: s["containers"][0].update(securityContext={"privileged": True}),
        lambda s: s.update(
            initContainers=[{"name": "i", "securityContext": {"capabilities": {"add": ["SETUID"]}}}]
        ),
        lambda s: (
            s.pop("securityContext"),
            s["containers"][0].update(securityContext=dict(SAFE)),
            s.update(initContainers=[{"name": "i"}]),  # its identity is the image's: unknown
        ),
    ],
)
def test_a_pod_whose_identity_is_undeclared_or_unsafe_is_refused(mutate: Any) -> None:
    """An agent whose uid the pod does not declare could be the sensor's (its image's USER), and
    a root or capable one could become it: either could stop and impersonate the sensor."""
    pod = _pod()
    mutate(pod["spec"])
    assert _refused(pod) == ephemeral.REFUSED_UID_UNSAFE == "target_uid_unsafe"


def test_each_containers_own_context_overrides_the_pods() -> None:
    pod = _pod()
    pod["spec"].pop("securityContext")
    pod["spec"]["containers"][0]["securityContext"] = {
        **SAFE,
        "capabilities": {"drop": ["ALL"], "add": []},
        "privileged": False,
    }
    ops = ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")
    assert ops[1]["value"][0] == _container()  # type: ignore[index]


def test_a_declared_sensor_uid_keeps_its_own_code() -> None:
    pod = _pod()
    pod["spec"]["containers"][0]["securityContext"] = {"runAsUser": 61000}
    assert _refused(pod) == ephemeral.REFUSED_SENSOR_UID


# --- round 2, M2: every identity in the pod, and the groups ---------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: (  # its identity is the image's: unknown
            s.pop("securityContext"),
            s["containers"][0].update(securityContext=dict(SAFE)),
            s.update(ephemeralContainers=[{"name": "debugger", "image": "busybox"}]),
        ),
        lambda s: s.update(
            ephemeralContainers=[
                {"name": "debugger", "securityContext": {**SAFE, "capabilities": {"add": ["KILL"]}}}
            ]
        ),
        lambda s: s["securityContext"].update(supplementalGroups=[10, 61000]),
        lambda s: s["securityContext"].update(fsGroup=61000),
    ],
)
def test_a_debug_container_or_the_sensors_group_in_the_pod_is_unsafe(mutate: Any) -> None:
    """A non-sensor ephemeral container (``kubectl debug``) is checked like the
    others, and a pod whose supplementalGroups or fsGroup hold the sensor's gid is refused."""
    pod = _pod()
    mutate(pod["spec"])
    assert _refused(pod) == "target_uid_unsafe"


def test_a_safe_debug_container_and_other_groups_are_accepted() -> None:
    pod = _pod(ephemeralContainers=[{"name": "debugger", "securityContext": dict(SAFE)}])
    pod["spec"]["securityContext"].update(supplementalGroups=[10, 20], fsGroup=10001)
    pod["status"]["ephemeralContainerStatuses"] = [_status_of("debugger")]
    ops = ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")
    assert ops[1]["value"] == _container()


# --- who runs, as the kubelet reports it (D25) ------------------------------------------------------

UNKNOWN = "target_identity_unknown"


def _linux(**changes: Any) -> dict[str, Any]:
    return {"linux": {**RUNTIME["linux"], **changes}}


def _reported(kind: str, name: str, status: dict[str, Any] | None) -> dict[str, Any]:
    """A safe pod with one more container of ``kind``, whose status is ``status`` (None: none)."""
    key = {
        "containers": "containerStatuses",
        "initContainers": "initContainerStatuses",
        "ephemeralContainers": "ephemeralContainerStatuses",
    }[kind]
    pod = _pod()
    pod["spec"].setdefault(kind, []).append({"name": name, "image": "x"})
    pod["status"].setdefault(key, [])
    if status is not None:
        pod["status"][key].append(status)
    return pod


KINDS = pytest.mark.parametrize("kind", ["containers", "initContainers", "ephemeralContainers"])


@KINDS
@pytest.mark.parametrize("state", [{"running": {}}, {"terminated": {"exitCode": 0}}, {}])
def test_a_pod_whose_runtime_uid_is_61000_is_refused(kind: str, state: dict[str, Any]) -> None:
    """What the pod declares is safe; who its first process runs as is not."""
    status = _status_of("other", user=_linux(uid=61000), state=state)
    assert _refused(_reported(kind, "other", status)) == ephemeral.REFUSED_SENSOR_UID


@KINDS
@pytest.mark.parametrize(
    "changes", [{"gid": 61000}, {"supplementalGroups": [10001, 61000]}], ids=["gid", "group"]
)
def test_a_pod_whose_runtime_gid_or_supplemental_group_is_61000_is_refused(
    kind: str, changes: dict[str, Any]
) -> None:
    """An image's ``/etc/group`` can put the agent's user in group 61000, unseen in the spec."""
    status = _status_of("other", user=_linux(**changes))
    assert _refused(_reported(kind, "other", status)) == ephemeral.REFUSED_SENSOR_UID


@KINDS
@pytest.mark.parametrize(
    "user",
    [
        None,
        "x",
        {},
        {"linux": None},
        {"linux": {"uid": 10001}},
        {"linux": {"gid": 10001}},
        _linux(uid="10001"),
        _linux(uid=True),
        _linux(gid=10001.0),
        _linux(supplementalGroups="61000"),
        _linux(supplementalGroups=[10001, "61000"]),
        _linux(supplementalGroups=[True]),
    ],
)
def test_a_running_container_without_runtime_identity_is_refused(kind: str, user: Any) -> None:
    status = _status_of("other", user=user)
    if user is None:
        del status["user"]  # an old runtime, or a kubelet that does not report it
    assert _refused(_reported(kind, "other", status)) == UNKNOWN
    assert ephemeral.REFUSED_IDENTITY_UNKNOWN == UNKNOWN


@KINDS
@pytest.mark.parametrize("state", [{"waiting": {"reason": "ContainerCreating"}}, {}, "x", None])
def test_a_container_that_has_yet_to_run_has_no_known_identity(kind: str, state: Any) -> None:
    """It would run beside the sensor later, as nobody knows whom: absence is never clean."""
    status = None if state is None else {"name": "other", "state": state}
    assert _refused(_reported(kind, "other", status)) == UNKNOWN


@pytest.mark.parametrize("status", [None, "x", {}, {"containerStatuses": "x"}])
def test_a_pod_without_container_statuses_is_refused(status: Any) -> None:
    pod = _pod()
    pod["status"] = status
    assert _refused(pod) == UNKNOWN


def test_a_container_that_ended_and_can_run_again_needs_its_identity() -> None:
    ended = {"name": "other", "state": {"terminated": {"exitCode": 1}}}
    assert _refused(_reported("containers", "other", ended)) == UNKNOWN
    sidecar = _reported("initContainers", "other", ended)
    sidecar["spec"]["initContainers"][0]["restartPolicy"] = "Always"
    assert _refused(sidecar) == UNKNOWN


@pytest.mark.parametrize("kind", ["initContainers", "ephemeralContainers"])
def test_a_container_that_ended_for_good_needs_no_identity(kind: str) -> None:
    ended = {"name": "other", "state": {"terminated": {"exitCode": 0}}}
    pod = _reported(kind, "other", ended)
    assert ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")


def test_a_container_with_no_supplemental_groups_is_known() -> None:
    """The API omits an empty list; a uid and a gid it always gives."""
    pod = _pod()
    del pod["status"]["containerStatuses"][0]["user"]["linux"]["supplementalGroups"]
    assert ephemeral.attach_patch(pod, session_id=SID, image=IMAGE, target_container="agent")


def test_a_known_61000_is_named_before_an_unknown_identity() -> None:
    pod = _reported("containers", "other", _status_of("other", user=_linux(uid=61000)))
    del pod["status"]["containerStatuses"][0]["user"]
    assert _refused(pod) == ephemeral.REFUSED_SENSOR_UID


@pytest.mark.parametrize("kind", ["containers", "initContainers"])
@pytest.mark.parametrize("who", [None, {"linux": {"uid": 10001, "gid": 61000}}])
def test_a_workload_dressed_as_a_sensor_is_not_exempt(kind: str, who: Any) -> None:
    """S C-m1: only an ephemeral container is an earlier sensor. A normal or init one (a sidecar
    too) with a sensor's name and image is the workload's, and says who it runs as."""
    pod = _pod()
    name = "br-sensor-hs-ffffffffffffffff"
    dressed = {"name": name, "image": IMAGE, "restartPolicy": "Always"}
    pod["spec"][kind] = [*pod["spec"].get(kind, []), dressed]
    key = {"containers": "containerStatuses", "initContainers": "initContainerStatuses"}[kind]
    status = {"name": name, "state": {"running": {}}} | ({"user": who} if who else {})
    pod["status"][key] = [*pod["status"].get(key, []), status]
    assert _refused(pod) == (ephemeral.REFUSED_SENSOR_UID if who else UNKNOWN)
