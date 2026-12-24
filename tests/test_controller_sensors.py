# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's pod sensors (TASK-014, E7): at a session's open the sensor is attached to the
session's target pod, then its log is read (``read_sensor``) and checked on its own timer
(``keep_checking``) until the session is closed, aborted or past its expiry (``--until``); a
signed extension moves that expiry. The reader asks the pod whether the sensor terminated."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

import pytest

from bladerunner.controller import sensors as sensors_module
from bladerunner.controller.sensors import PodSensors
from bladerunner.k8s import ephemeral, sensor_stream
from bladerunner.k8s.client import NotFound, Unprocessable
from bladerunner.k8s.ephemeral import AttachRefused

SID = "hs-0123456789abcdef"
IMAGE = "bladerunner-pod-sensor@sha256:" + "ab" * 32
POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"
EXPIRES = "2026-12-12T10:00:00+00:00"
OPENED = {
    "session_id": SID,
    "state": "preparing",
    "scope": {"cluster": "c", "namespace": "agents", "kind": "Pod", "name": "agent-0"},
    "expires_at": EXPIRES,
}
POD = {
    "metadata": {
        "name": "agent-0",
        "uid": "1f2e3d4c-0000-4000-8000-000000000001",
        "labels": {"app": "agent"},
    },
    "spec": {
        "securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "runAsNonRoot": True},
        "containers": [{"name": "agent", "image": "agent@sha256:" + "c" * 64}],
    },
    "status": {
        "containerStatuses": [
            {
                "name": "agent",
                "state": {"running": {}},
                "user": {"linux": {"uid": 10001, "gid": 10001, "supplementalGroups": [10001]}},
            }
        ]
    },
}
NS_PATH = "/api/v1/namespaces/agents"
RESTRICTED = {"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}


class Api:
    def __init__(self, pod: Any = POD) -> None:
        self.pod = pod
        self.calls: list[tuple[str, str]] = []

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        if path == NS_PATH:  # W2: is the namespace restricted? (not one of the pod's reads)
            return dict(RESTRICTED)
        self.calls.append(("GET", path))
        return dict(self.pod)

    def patch(self, path: str, ops: Any) -> dict[str, Any]:
        self.calls.append(("PATCH", path))
        return {}

    def stream_lines(self, *args: Any, **kwargs: Any) -> Any:
        return iter(())


class Ingest:
    def __init__(self) -> None:
        self.records: list[tuple[Any, ...]] = []
        self.statuses: list[tuple[str, str, str]] = []
        self.status_sensors: list[str] = []  # the sensor each status names
        self.sensors: list[Any] = []  # the sensor each record names
        self.attached: list[tuple[str, str, str]] = []

    def ingest(self, *args: Any, sensor: Any = None) -> str:
        self.records.append(args)
        self.sensors.append(sensor)
        return "events/000001"

    def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> None:
        self.attached.append((session_id, sensor, target_container))

    def status(self, session_id: str, sensor: str, status: str, reason: str) -> None:
        self.statuses.append((session_id, status, reason))
        self.status_sensors.append(sensor)


class Spawned:
    """Threads asked for, not started: the test runs or inspects them."""

    def __init__(self) -> None:
        self.jobs: list[tuple[str, Callable[[], None]]] = []

    def __call__(self, name: str, job: Callable[[], None]) -> None:
        self.jobs.append((name, job))


def _sensors(
    api: Api | None = None, ingest: Ingest | None = None, **options: Any
) -> tuple[PodSensors, Api, Ingest, Spawned]:
    api, ingest, spawned = api or Api(), ingest or Ingest(), Spawned()
    found = PodSensors(api, ingest, IMAGE, spawn=spawned, wait_s=1.0, **options)  # type: ignore[arg-type]
    return found, api, ingest, spawned


def test_the_sensor_is_attached_to_the_sessions_target_with_the_pinned_image() -> None:
    sensors, api, _, spawned = _sensors()
    assert sensors.attach(OPENED) == ("agent", POD["metadata"]["uid"], POD["metadata"]["labels"])
    assert api.calls == [
        ("GET", POD_PATH),
        ("PATCH", POD_PATH + "/ephemeralcontainers"),
        ("GET", POD_PATH),  # who runs, once it is attached
    ]
    assert spawned.jobs == []  # nothing is read before the sensors are marked ready
    assert sensors.sessions() == [SID]


def test_reading_starts_with_a_reader_and_a_timer_until_the_sessions_expiry() -> None:
    sensors, _, ingest, spawned = _sensors()
    sensors.attach(OPENED)
    sensors.start(SID)
    assert [name for name, _ in spawned.jobs] == [f"sensor-read-{SID}", f"sensor-check-{SID}"]
    stream = sensors.stream(SID)
    assert stream._expires_at == datetime.fromisoformat(EXPIRES).timestamp()
    # the stream records through the ingest and declares through it
    stream.feed(b'{"seq":1,"ts":1.0,"source":"pod","kind":"exec","data":{"argv":["x"]}}')
    stream.feed(b"not json")
    assert ingest.records[0][:3] == (SID, "pod", "exec")
    assert ingest.statuses == [(SID, "DEGRADED", "line_rejected")]


def test_the_jobs_read_the_sessions_sensor_and_check_it(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def read(client: Any, namespace: str, pod: str, stream: Any, **kw: Any) -> None:
        seen["read"] = (client, namespace, pod, stream.session_id)
        seen["terminated"] = kw["terminated"]

    def check(stream: Any, period_s: float) -> None:
        seen["check"] = (stream.session_id, period_s)

    monkeypatch.setattr(sensors_module, "read_sensor", read)
    monkeypatch.setattr(sensors_module, "keep_checking", check)
    terminated_pod = {
        **POD,
        "spec": {
            **POD["spec"],
            "ephemeralContainers": [{"name": f"br-sensor-{SID}", "image": IMAGE}],
        },
        "status": {
            **POD["status"],
            "ephemeralContainerStatuses": [
                {"name": f"br-sensor-{SID}", "state": {"terminated": {"exitCode": 0}}}
            ],
        },
    }
    api = Api()
    sensors, _, _, spawned = _sensors(api, check_period_s=2.5)
    sensors.attach(OPENED)
    api.pod = terminated_pod
    sensors.start(SID)
    for _, job in spawned.jobs:
        job()
    assert seen["read"] == (api, "agents", "agent-0", SID)
    assert seen["check"] == (SID, 2.5)
    assert seen["terminated"]() is True
    assert api.calls[-1] == ("GET", POD_PATH)


def test_stop_closes_the_stream_and_forgets_the_session() -> None:
    sensors, _, _, _ = _sensors()
    sensors.attach(OPENED)
    sensors.start(SID)
    stream = sensors.stream(SID)
    sensors.stop(SID)
    assert stream.closed
    assert sensors.sessions() == []
    sensors.stop(SID)  # twice, or never attached: nothing to do
    sensors.stop("hs-ffffffffffffffff")


def test_a_session_attached_but_never_started_is_stopped_too() -> None:
    sensors, _, _, spawned = _sensors()
    sensors.attach(OPENED)
    sensors.stop(SID)
    assert sensors.sessions() == []
    with pytest.raises(KeyError):
        sensors.start(SID)
    assert spawned.jobs == []


def test_an_extension_moves_the_expiry() -> None:
    sensors, _, _, spawned = _sensors()
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    later = datetime(2026, 12, 12, 11, 0, tzinfo=UTC)
    sensors.extend(SID, later.isoformat())
    assert first._expires_at == later.timestamp()  # the same sensor is read to the new end
    assert sensors.stream(SID) is first
    sensors.extend("hs-ffffffffffffffff", later.isoformat())  # not ours: nothing
    sensors.extend(SID, "not a time")  # malformed: the expiry stays
    assert sensors.stream(SID)._expires_at == later.timestamp()
    assert sensors.stream(SID).generation == 0
    assert spawned.jobs[2:] == []  # no sensor is attached at an extension (W1)


def test_an_extension_before_the_start_is_kept() -> None:
    sensors, _, _, _ = _sensors()
    sensors.attach(OPENED)
    later = datetime(2026, 12, 12, 11, 0, tzinfo=UTC)
    sensors.extend(SID, later.isoformat())
    sensors.start(SID)
    assert sensors.stream(SID)._expires_at == later.timestamp()


@pytest.mark.parametrize(
    "opened",
    [
        {**OPENED, "session_id": "../x"},
        {**OPENED, "scope": "agents"},
        {**OPENED, "scope": {**OPENED["scope"], "kind": "Deployment"}},  # type: ignore[dict-item]
        {**OPENED, "scope": {**OPENED["scope"], "namespace": 7}},  # type: ignore[dict-item]
        {**OPENED, "expires_at": "tomorrow"},
        {**OPENED, "expires_at": "2026-12-12T10:00:00"},  # no zone
        {k: v for k, v in OPENED.items() if k != "expires_at"},
    ],
)
def test_an_open_answer_out_of_shape_attaches_nothing(opened: Mapping[str, Any]) -> None:
    sensors, api, _, _ = _sensors()
    with pytest.raises(AttachRefused) as refused:
        sensors.attach(opened)
    assert refused.value.code == "engine_answer_malformed"
    assert api.calls == []


def test_a_refused_attach_keeps_nothing() -> None:
    sensors, _api, _, _ = _sensors(Api({**POD, "spec": {"containers": []}}))
    with pytest.raises(AttachRefused) as refused:
        sensors.attach(OPENED)
    assert refused.value.code == ephemeral.REFUSED_NO_TARGET
    assert sensors.sessions() == []


def test_one_session_is_attached_once_and_the_number_of_sessions_is_bounded() -> None:
    sensors, _, _, _ = _sensors(max_sessions=1)
    sensors.attach(OPENED)
    with pytest.raises(AttachRefused) as again:
        sensors.attach(OPENED)
    assert again.value.code == ephemeral.REFUSED_ALREADY_ATTACHED
    other = {**OPENED, "session_id": "hs-ffffffffffffffff"}
    with pytest.raises(AttachRefused) as full:
        sensors.attach(other)
    assert full.value.code == "too_many_sensors"


def test_the_threads_are_daemons_named_for_the_session() -> None:
    import threading

    done = threading.Event()
    sensors_module._spawn("sensor-test", done.set)
    assert done.wait(5)


def test_the_timer_period_is_the_readers() -> None:
    assert sensors_module.CHECK_PERIOD_S == sensor_stream.CHECK_PERIOD_S


# --- one sensor per pod; an extension's sensor follows the current one's end ---------

LATER = datetime(2099, 1, 1, 11, 0, tzinfo=UTC).isoformat()  # far ahead: no expiry in a test
PAST = datetime(2000, 1, 1, tzinfo=UTC).isoformat()
HEARTBEAT = (
    b'{"seq":1,"ts":1.0,"source":"sensors","kind":"heartbeat","data":{"sensor":"pod",'
    b'"poll_s":2.0,"scan_start":1.0,"complete":true,"partial":null,"not_stopped":1,"stopped":0,'
    b'"pid1_start":10,"sensor_pid":50,"sensor_start":900,"still_since":null,"still_breaks":0,'
    b'"still_break":null,"still_break_at":null,"still_problem":"not_stopped"}}'
)


def _run(spawned: Spawned, name: str) -> None:
    (job,) = [job for found, job in spawned.jobs if found == name]
    job()


def _names(spawned: Spawned) -> list[str]:
    return [name for name, _ in spawned.jobs]


class Patches(Api):
    """The API, recording each patch's ops; ``refuse`` makes the patches fail."""

    def __init__(self, pod: Any = POD, refuse: Exception | None = None) -> None:
        super().__init__(pod)
        self.ops: list[Any] = []
        self.refuse = refuse

    def patch(self, path: str, ops: Any) -> dict[str, Any]:
        self.calls.append(("PATCH", path))
        if self.refuse is not None:
            raise self.refuse
        self.ops.append(ops)
        return {}


def _patched(api: Patches) -> list[str]:
    names = []
    for ops in api.ops:
        value = ops[1]["value"]
        names.append((value[0] if isinstance(value, list) else value)["name"])
    return names


def _ended(last: int, exit_code: int = 0) -> dict[str, Any]:
    """The pod once the sensors 0 to ``last`` were attached and every one of them terminated,
    the last with ``exit_code``."""
    names = [ephemeral.sensor_name(SID, n) for n in range(last + 1)]
    return {
        **POD,
        "spec": {
            **POD["spec"],
            "ephemeralContainers": [{"name": name, "image": IMAGE} for name in names],
        },
        "status": {
            **POD["status"],
            "ephemeralContainerStatuses": [
                {"name": name, "state": {"terminated": {"exitCode": 0 if n < last else exit_code}}}
                for n, name in enumerate(names)
            ],
        },
    }


class Readers:
    """``read_sensor`` replaced: each stream's ``terminated`` question, by generation."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.asked: dict[int, Callable[[], bool | str]] = {}
        monkeypatch.setattr(sensors_module, "read_sensor", self._read)

    def _read(self, client: Any, namespace: str, pod: str, stream: Any, **kw: Any) -> None:
        self.asked[stream.generation] = kw["terminated"]


def _extended(
    monkeypatch: pytest.MonkeyPatch, api: Patches | None = None, ingest: Ingest | None = None
) -> tuple[PodSensors, Patches, Ingest, Spawned, Readers]:
    """A started session with a signed extension accepted, its reader's question captured."""
    readers = Readers(monkeypatch)
    sensors, found_api, found_ingest, spawned = _sensors(api or Patches(), ingest)
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-read-{SID}")
    return sensors, found_api, found_ingest, spawned, readers  # type: ignore[return-value]


def test_a_signed_extension_moves_the_expiry_and_attaches_nothing() -> None:
    """W1: at most one running sensor per pod: the extension only moves the reading's end."""
    api = Patches()
    sensors, _, ingest, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    sensors.extend(SID, LATER)
    assert _patched(api) == [f"br-sensor-{SID}"]
    assert not any(name.startswith("sensor-extend-") for name in _names(spawned))
    assert first._expires_at == datetime.fromisoformat(LATER).timestamp()
    assert sensors.stream(SID) is first and not first.closed
    assert ingest.statuses == []


def test_each_sensors_stream_knows_the_pod_it_was_attached_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TASK-016 b10: the uid the attach patch tested, for the first sensor and for the one that
    follows it. A pod made again is read by neither (``test_sensor_log_identity``)."""
    sensors, api, _, spawned, readers = _extended(monkeypatch)
    first, uid = sensors.stream(SID), POD["metadata"]["uid"]
    assert first.pod_uid == uid
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    _run(spawned, f"sensor-extend-{SID}-1")
    second = sensors.stream(SID)
    assert second is not first
    assert second.pod_uid == first.pod_uid == uid


def test_the_next_sensor_follows_the_current_ones_end_in_an_extended_live_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    first = sensors.stream(SID)
    api.pod = _ended(0)  # its fixed lifetime is over: exit code 0
    assert readers.asked[0]() is True
    assert first.closed  # its end is not the session's: nothing declared for it
    _run(spawned, f"sensor-extend-{SID}-1")
    assert _patched(api) == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]
    second = sensors.stream(SID)
    assert second.generation == 1 and not second.closed
    assert _names(spawned)[-2:] == [f"sensor-read-{SID}-1", f"sensor-check-{SID}-1"]
    # nothing was read from the old sensor's end to the new one's first line
    assert ingest.statuses == [(SID, "DEGRADED", "handover_gap_1")]
    assert ingest.attached == [(SID, f"br-sensor-{SID}-1", "agent")]
    second.feed(HEARTBEAT)  # its seq starts at 1 again: no gap, no replay
    assert ingest.statuses == [(SID, "DEGRADED", "handover_gap_1")]


def test_a_sensor_that_ends_before_any_extension_has_no_successor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    readers = Readers(monkeypatch)
    api = Patches()
    sensors, _, _, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    api.pod = _ended(0)
    assert readers.asked[0]() is True  # the reader declares it (sensor_terminated)
    assert not sensors.stream(SID).closed
    assert not any(name.startswith("sensor-extend-") for name in _names(spawned))
    assert _patched(api) == [f"br-sensor-{SID}"]


def test_a_sensor_that_ends_past_the_sessions_expiry_has_no_successor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, _, spawned, readers = _extended(monkeypatch)
    sensors.extend(SID, PAST)  # the session's end has come
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    assert not any(name.startswith("sensor-extend-") for name in _names(spawned))


def test_a_killed_sensor_in_an_extended_session_is_declared_then_followed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0, exit_code=137)  # not its fixed end
    assert readers.asked[0]() is True
    _run(spawned, f"sensor-extend-{SID}-1")
    assert ingest.statuses == [
        (SID, "UNAVAILABLE", "sensor_terminated"),
        (SID, "DEGRADED", "handover_gap_1"),
    ]
    assert sensors.stream(SID).generation == 1


def test_each_generations_status_names_that_generations_sensor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0, exit_code=137)
    assert readers.asked[0]() is True
    _run(spawned, f"sensor-extend-{SID}-1")
    # the end of the first sensor and the gap before the second: each names its own sensor
    assert ingest.status_sensors == [
        f"br-sensor-{SID}",
        f"br-sensor-{SID}-1",
    ]
    assert sensors.stream(SID).generation == 1


def test_an_end_is_followed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    _, api, _, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    assert readers.asked[0]() is True  # asked again (a failed connection's last read)
    assert [n for n in _names(spawned) if n.startswith("sensor-extend-")] == [
        f"sensor-extend-{SID}-1"
    ]


def test_a_successor_that_cannot_be_attached_is_declared(monkeypatch: pytest.MonkeyPatch) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0)
    api.refuse = Unprocessable(422, "PATCH")
    assert readers.asked[0]() is True
    _run(spawned, f"sensor-extend-{SID}-1")
    # no roll back of a signed extension: UNAVAILABLE, and its timer keeps the status sent
    assert ingest.statuses == [
        (SID, "DEGRADED", "handover_gap_1"),
        (SID, "UNAVAILABLE", "extension_sensor_not_attached"),
    ]
    failed = sensors._sensors[SID].streams[-1]
    assert _names(spawned)[-1] == f"sensor-check-{SID}-1"
    failed._alive_at -= 10_000  # never a missing heartbeat: there is no sensor to hear from
    failed.check()
    assert failed.closed
    assert (SID, "UNAVAILABLE", "heartbeat_missing") not in ingest.statuses
    # a later extension reads no ended sensor again
    sensors.extend(SID, LATER)
    assert f"sensor-read-{SID}-1" not in _names(spawned)


def _restarting(last: int = 0) -> dict[str, Any]:
    """The sensors ended while the target's container is between two of its runs."""
    pod = _ended(last)
    waiting = {"name": "agent", "state": {"waiting": {"reason": "CrashLoopBackOff"}}}
    return {**pod, "status": {**pod["status"], "containerStatuses": [waiting]}}


def _waits(monkeypatch: pytest.MonkeyPatch, turn: Callable[[int], None]) -> list[float]:
    waits: list[float] = []

    def wait(self: sensor_stream.SensorStream, seconds: float) -> bool:
        waits.append(seconds)
        turn(len(waits))
        return self.closed

    monkeypatch.setattr(sensor_stream.SensorStream, "wait", wait)
    return waits


def test_a_successor_waits_for_a_container_that_restarts_at_the_hand_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C M-3: the suspect chooses when its container restarts. One between two runs when the sensor
    changes delays the next sensor, declared, and does not leave the session without one."""
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _restarting()
    assert readers.asked[0]() is True

    def turn(n: int) -> None:
        if n == 3:
            api.pod = _ended(0)

    waits = _waits(monkeypatch, turn)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert waits == [1.0, 2.0, 4.0]
    assert _patched(api) == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]
    assert sensors.stream(SID).generation == 1
    assert ingest.statuses == [
        (SID, "DEGRADED", "handover_gap_1"),
        (SID, "DEGRADED", "extension_sensor_delayed"),
    ]


def test_a_successor_that_waits_in_vain_is_declared(monkeypatch: pytest.MonkeyPatch) -> None:
    _, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _restarting()
    assert readers.asked[0]() is True
    waits = _waits(monkeypatch, lambda n: None)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert sum(waits) == sensors_module.SUCCESSOR_WAIT_S
    assert waits[:-1] == sorted(waits[:-1]) and max(waits) <= sensors_module.SUCCESSOR_MAX_DELAY_S
    assert ingest.statuses[-1] == (SID, "UNAVAILABLE", "extension_sensor_not_attached")


def test_a_successor_is_not_waited_for_once_the_session_ended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _restarting()
    assert readers.asked[0]() is True
    waits = _waits(monkeypatch, lambda n: sensors.stop(SID))
    _run(spawned, f"sensor-extend-{SID}-1")
    assert waits == [1.0]
    assert _patched(api) == [f"br-sensor-{SID}"]
    assert (SID, "UNAVAILABLE", "extension_sensor_not_attached") not in ingest.statuses


class Exits(Patches):
    """The target's container ends as soon as the next sensor is in the pod, and stays between two
    runs (the attack of C-I2): the API then refuses a second container of that name, as it does."""

    def patch(self, path: str, ops: Any) -> dict[str, Any]:
        if _patched(self):
            names = [c["name"] for c in self.pod["spec"].get("ephemeralContainers", [])]
            value = ops[1]["value"]
            new = (value[0] if isinstance(value, list) else value)["name"]
            assert new not in names, "the same sensor is never patched twice"
            answer = super().patch(path, ops)
            self.pod = _placed(new, self.pod, _restarting())
            return answer
        return super().patch(path, ops)


def _placed(name: str, pod: Any, state: Any) -> dict[str, Any]:
    """``pod`` with the sensor ``name`` running beside a target in the state of ``state``."""
    earlier = pod["spec"].get("ephemeralContainers", [])
    sent = ephemeral.sensor_container(session_id=SID, image=IMAGE, target_container="agent")
    statuses = pod["status"].get("ephemeralContainerStatuses", [])
    return {
        **pod,
        "spec": {**pod["spec"], "ephemeralContainers": [*earlier, {**sent, "name": name}]},
        "status": {
            "containerStatuses": state["status"]["containerStatuses"],
            "ephemeralContainerStatuses": [*statuses, {"name": name, "state": {"running": {}}}],
        },
    }


def _left_at_the_hand_over(
    monkeypatch: pytest.MonkeyPatch, turn: Callable[[int, Patches], None]
) -> tuple[PodSensors, Patches, Ingest, Spawned, list[float]]:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch, Exits())
    sensors._wait_s = 0.001  # the attach's own wait, on the real clock
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    waits = _waits(monkeypatch, lambda n: turn(n, api))
    _run(spawned, f"sensor-extend-{SID}-1")
    return sensors, api, ingest, spawned, waits


def test_a_sensor_placed_as_the_agent_exits_is_confirmed_later_and_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Security review C-I2: the suspect ends its process when it sees the next sensor. Who runs is
    asked again, with no other patch, and the sensor that is already there is named and read."""

    def turn(n: int, api: Patches) -> None:
        if n == 3:
            api.pod = {
                **api.pod,
                "status": {
                    **api.pod["status"],
                    "containerStatuses": POD["status"]["containerStatuses"],
                },
            }

    sensors, api, ingest, spawned, waits = _left_at_the_hand_over(monkeypatch, turn)
    assert waits == [1.0, 2.0, 4.0]
    assert _patched(api) == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]
    stream = sensors.stream(SID)
    assert (stream.generation, stream.pod_uid) == (1, POD["metadata"]["uid"])
    assert ingest.attached == [(SID, f"br-sensor-{SID}-1", "agent")]
    assert f"sensor-read-{SID}-1" in _names(spawned)
    assert ingest.statuses == [
        (SID, "DEGRADED", "handover_gap_1"),
        (SID, "DEGRADED", "extension_sensor_delayed"),
    ]


def test_a_sensor_placed_and_never_confirmed_is_declared_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, api, ingest, spawned, waits = _left_at_the_hand_over(monkeypatch, lambda n, api: None)
    assert sum(waits) == sensors_module.SUCCESSOR_WAIT_S
    assert _patched(api) == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]
    assert ingest.statuses[-1] == (SID, "UNAVAILABLE", "sensor_left_attached")
    assert (SID, "UNAVAILABLE", "extension_sensor_not_attached") not in ingest.statuses
    assert f"sensor-read-{SID}-1" not in _names(spawned)


def test_a_sensor_placed_beside_another_image_is_never_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def turn(n: int, api: Patches) -> None:
        containers = [{**POD["spec"]["containers"][0], "image": "evil@sha256:" + "e" * 64}]
        api.pod = {
            "metadata": POD["metadata"],
            "spec": {**api.pod["spec"], "containers": containers},
            "status": {**api.pod["status"], **POD["status"]},
        }

    _, _, ingest, spawned, waits = _left_at_the_hand_over(monkeypatch, turn)
    assert waits == [1.0]
    assert ingest.statuses[-1] == (SID, "UNAVAILABLE", "sensor_left_attached")
    assert f"sensor-read-{SID}-1" not in _names(spawned)


def test_a_next_sensor_whose_patch_was_never_confirmed_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, api, ingest, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    _waits(monkeypatch, lambda n: None)
    attached = ephemeral.Attached("agent", POD["metadata"]["uid"])

    def lost(*args: Any, **kwargs: Any) -> Any:
        raise ephemeral.SensorLeft(
            "attach_unconfirmed", "attach_unconfirmed", attached, [], {}, True
        )

    monkeypatch.setattr(ephemeral, "attach", lost)
    monkeypatch.setattr(ephemeral, "confirm", lost)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert ingest.statuses[-1] == (SID, "UNAVAILABLE", "sensor_unconfirmed")


def test_an_open_does_not_wait_for_a_container_that_restarts() -> None:
    sensors, api, _, _ = _sensors(Patches({**_restarting(), "spec": POD["spec"]}))
    with pytest.raises(AttachRefused) as refused:
        sensors.attach(OPENED)
    assert refused.value.code == ephemeral.REFUSED_IDENTITY_UNKNOWN
    assert [method for method, _ in api.calls] == ["GET"]


def test_the_last_sensor_has_no_successor(monkeypatch: pytest.MonkeyPatch) -> None:
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    for n in range(ephemeral.MAX_GENERATION):
        api.pod = _ended(n)
        assert readers.asked[n]() is True
        _run(spawned, f"sensor-extend-{SID}-{n + 1}")
        _run(spawned, f"sensor-read-{SID}-{n + 1}")
    api.pod = _ended(ephemeral.MAX_GENERATION)
    assert readers.asked[ephemeral.MAX_GENERATION]() is True  # declared by its reader
    assert not sensors.stream(SID).closed
    extends = [n for n in _names(spawned) if n.startswith("sensor-extend-")]
    assert len(extends) == ephemeral.MAX_GENERATION
    assert [s for _, s, c in ingest.statuses if s == "DEGRADED"] == ["DEGRADED"] * 4
    assert [c for _, _, c in ingest.statuses] == [
        sensors_module.handover_gap(n) for n in range(1, ephemeral.MAX_GENERATION + 1)
    ]


def test_a_pod_that_is_gone_is_target_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    """The reader stops at a deleted pod instead of reading it every 30 s."""

    class Gone(Patches):
        gone = False

        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            if self.gone:
                raise NotFound(404, "GET")
            return super().get(path, query)

    readers = Readers(monkeypatch)
    api = Gone()
    sensors, _, _, spawned = _sensors(api)
    sensors.attach(OPENED)
    api.gone = True
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    assert readers.asked[0]() == "target_gone"


def test_an_extension_after_the_expiry_close_reads_the_same_sensor_on() -> None:
    """The expiry close is not final while the engine can still extend. The
    sensor still runs (one per pod): its log is read again from where the reading stopped."""
    api = Patches()
    sensors, _, ingest, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    first.feed(_line(1))
    first.feed(_line(2))
    first._expires_at = 0.0
    first.check()  # the controller's clock passed the expiry first
    assert first.closed
    sensors.extend(SID, LATER)  # then the engine's accepted extension arrives
    again = sensors.stream(SID)
    assert again is not first and again.generation == 0 and not again.closed
    assert again.last_seq == 2
    assert _names(spawned)[-2:] == [f"sensor-read-{SID}", f"sensor-check-{SID}"]
    assert _patched(api) == [f"br-sensor-{SID}"]  # nothing attached
    again.reconnected()  # its log comes again from the start
    assert again.feed(_line(1)) == "duplicate"
    assert again.feed(_line(3)) == "recorded"
    assert len(ingest.records) == 3 and ingest.statuses == []


def test_stop_closes_every_stream_of_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    sensors, api, _, spawned, readers = _extended(monkeypatch)
    first = sensors.stream(SID)
    api.pod = _ended(0)
    readers.asked[0]()
    _run(spawned, f"sensor-extend-{SID}-1")
    second = sensors.stream(SID)
    sensors.stop(SID)
    assert first.closed and second.closed


def test_a_stop_before_the_successors_attach_reads_nothing_more(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sensors, api, _, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0)
    readers.asked[0]()
    sensors.stop(SID)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert f"sensor-read-{SID}-1" not in _names(spawned)
    assert _patched(api) == [f"br-sensor-{SID}"]


def test_a_stop_while_the_successor_is_attached_reads_nothing_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class StopDuring(Patches):
        def patch(self, path: str, ops: Any) -> dict[str, Any]:
            if self.ops:  # the successor's patch: the session stops meanwhile
                sensors.stop(SID)
            return super().patch(path, ops)

    sensors, api, _, spawned, readers = _extended(monkeypatch, StopDuring())
    api.pod = _ended(0)
    readers.asked[0]()
    _run(spawned, f"sensor-extend-{SID}-1")
    assert f"sensor-read-{SID}-1" not in _names(spawned)
    assert sensors.sessions() == []


def _line(seq: int) -> bytes:
    return b'{"seq":%d,"ts":1.0,"source":"pod","kind":"exec","data":{"argv":["x"]}}' % seq


def test_each_record_names_the_sensor_that_read_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The name is the controller's, never the line's."""
    sensors, api, ingest, spawned, readers = _extended(monkeypatch)
    sensors.stream(SID).feed(_line(1))
    api.pod = _ended(0)
    readers.asked[0]()
    _run(spawned, f"sensor-extend-{SID}-1")
    sensors.stream(SID).feed(_line(1))
    assert ingest.sensors == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]


def test_a_successors_reader_asks_for_its_own_sensors_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, api, _, spawned, readers = _extended(monkeypatch)
    api.pod = _ended(0)
    readers.asked[0]()
    _run(spawned, f"sensor-extend-{SID}-1")
    _run(spawned, f"sensor-read-{SID}-1")
    running = _ended(1)
    running["status"]["ephemeralContainerStatuses"][1]["state"] = {"running": {}}
    api.pod = running
    assert readers.asked[1]() is False


def test_each_handover_gap_is_declared_with_its_sensors_number(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The engine writes a (status, code) pair once per session, so each gap has its own."""
    _, api, ingest, spawned, readers = _extended(monkeypatch)
    for n in (0, 1):
        api.pod = _ended(n)
        readers.asked[n]()
        _run(spawned, f"sensor-extend-{SID}-{n + 1}")
        _run(spawned, f"sensor-read-{SID}-{n + 1}")
    assert ingest.statuses == [
        (SID, "DEGRADED", "handover_gap_1"),
        (SID, "DEGRADED", "handover_gap_2"),
    ]


def test_a_successor_the_evidence_cannot_name_is_declared_and_read_anyway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ruled fallback: each record still names its sensor; the missing naming is declared."""

    class Unnamed(Ingest):
        def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> None:
            raise RuntimeError("the engine did not answer")

    sensors, api, ingest, spawned, readers = _extended(monkeypatch, ingest=Unnamed())
    api.pod = _ended(0)
    readers.asked[0]()
    _run(spawned, f"sensor-extend-{SID}-1")
    assert ingest.statuses == [
        (SID, "DEGRADED", "handover_gap_1"),
        (SID, "DEGRADED", "sensor_not_named"),
    ]
    assert _names(spawned)[-2:] == [f"sensor-read-{SID}-1", f"sensor-check-{SID}-1"]
    assert sensors.stream(SID).generation == 1


def test_a_successor_whose_thread_cannot_start_leaves_the_end_declared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Failing(Spawned):
        def __call__(self, name: str, job: Callable[[], None]) -> None:
            if name.startswith("sensor-extend-"):
                raise RuntimeError("can't start new thread")
            super().__call__(name, job)

    readers = Readers(monkeypatch)
    api, spawned = Patches(), Failing()
    sensors = PodSensors(api, Ingest(), IMAGE, spawn=spawned, wait_s=1.0)  # type: ignore[arg-type]
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-read-{SID}")
    api.pod = _ended(0)
    assert readers.asked[0]() is True
    first = sensors.stream(SID)
    assert not first.closed  # its reader declares the end (sensor_terminated)
    assert sensors._sensors[SID].generation == 0  # no sensor of that number was tried


def test_every_status_a_session_can_be_declared_fits_the_headroom() -> None:
    """Each (status, code) pair the controller can declare for one session, and each extension
    sensor it can name, is written from the engine's headroom: never refused for the quota. The
    pairs are the code's own list, which the next test keeps whole."""
    from bladerunner.controller import operator
    from bladerunner.engine.sessions import MAX_SENSOR_STATUSES

    namings = 1  # session.sensor_attached, once per extension's sensor: per generation, one
    assert operator.EXTENSION_SENSOR == sensors_module.NOT_ATTACHED_ON_EXTENSION
    # the engine counts per generation's sensor, so one generation's worst case is all of them
    assert len(operator.DECLARED) + namings <= MAX_SENSOR_STATUSES
    assert {
        (sensor_stream.DEGRADED, sensors_module.handover_gap(n))
        for n in range(1, ephemeral.MAX_GENERATION + 1)
    } <= operator.DECLARED
    assert sensor_stream.DECLARED <= sensors_module.DECLARED <= operator.DECLARED
    with pytest.raises(ValueError):
        sensors_module.handover_gap(ephemeral.MAX_GENERATION + 1)


def test_the_declared_list_holds_every_code_the_code_declares() -> None:
    """Every code written at a declaration in the stream, the sensors or the operator is in
    the list the headroom is counted from."""
    import re
    from pathlib import Path

    from bladerunner.controller import operator

    codes = {code for _, code in operator.DECLARED}
    found: set[str] = set()
    for module in (sensor_stream, sensors_module, operator):
        text = Path(str(module.__file__)).read_text("utf-8")
        found |= set(re.findall(r"_declare\((?:DEGRADED|UNAVAILABLE), \"([a-z_]+)\"\)", text))
        found |= set(re.findall(r"(?:terminated|ended|degraded)\(\"([a-z_]+)\"\)", text))
        for name in re.findall(r"declare\(session_id, ([A-Z_]+)\)", text):
            found.add(getattr(operator, name))
        for name in re.findall(r"\.(?:terminated|ended|degraded)\(([A-Z_]+)\)", text):
            found.add(getattr(sensors_module, name))
    found |= {"sensor_reported_degraded", "sensor_reported_unavailable"}  # built from the state
    assert found and found <= codes
    assert "reader_lost" in codes and "heartbeat_missing" in codes


# --- round 2, M4: a sensor stuck waiting is declared ---------------------------------------------


def _waiting(reason: str = "ErrImageNeverPull") -> dict[str, Any]:
    name = ephemeral.sensor_name(SID)
    return {
        **POD,
        "spec": {**POD["spec"], "ephemeralContainers": [{"name": name, "image": IMAGE}]},
        "status": {
            "ephemeralContainerStatuses": [{"name": name, "state": {"waiting": {"reason": reason}}}]
        },
    }


def test_a_sensor_stuck_waiting_past_its_bound_is_declared(monkeypatch: pytest.MonkeyPatch) -> None:
    """A sensor that never starts (its image never pulled) is declared
    UNAVAILABLE sensor_stuck_waiting once it waited past ``SENSOR_WAITING_S``; the pod then
    needs a restart by an administrator (docs/deployment.md)."""
    readers = Readers(monkeypatch)
    now = [1000.0]
    sensors, api, _, spawned = _sensors(Patches(), monotonic=lambda: now[0])
    sensors.attach(OPENED)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    api.pod = _waiting()
    assert readers.asked[0]() is False  # waiting, within its bound
    now[0] += sensors_module.SENSOR_WAITING_S + 1
    assert readers.asked[0]() == sensors_module.STUCK_WAITING == "sensor_stuck_waiting"
    assert (sensor_stream.UNAVAILABLE, "sensor_stuck_waiting") in sensors_module.DECLARED


def test_a_sensor_that_starts_within_its_bound_is_not_stuck(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    readers = Readers(monkeypatch)
    now = [1000.0]
    sensors, api, _, spawned = _sensors(Patches(), monotonic=lambda: now[0])
    sensors.attach(OPENED)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    api.pod = _waiting("ContainerCreating")
    assert readers.asked[0]() is False
    now[0] += 5
    running = _waiting()
    running["status"]["ephemeralContainerStatuses"][0]["state"] = {"running": {}}
    api.pod = running
    now[0] += sensors_module.SENSOR_WAITING_S + 1
    assert readers.asked[0]() is False
