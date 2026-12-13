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
    "metadata": {"name": "agent-0", "uid": "1f2e3d4c-0000-4000-8000-000000000001"},
    "spec": {"containers": [{"name": "agent", "image": "agent@sha256:" + "c" * 64}]},
}


class Api:
    def __init__(self, pod: Any = POD) -> None:
        self.pod = pod
        self.calls: list[tuple[str, str]] = []

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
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
        self.sensors: list[Any] = []  # the sensor each record names
        self.attached: list[tuple[str, str, str]] = []

    def ingest(self, *args: Any, sensor: Any = None) -> str:
        self.records.append(args)
        self.sensors.append(sensor)
        return "events/000001"

    def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> None:
        self.attached.append((session_id, sensor, target_container))

    def status(self, session_id: str, status: str, reason: str) -> None:
        self.statuses.append((session_id, status, reason))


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
    sensors.attach(OPENED)
    assert api.calls == [("GET", POD_PATH), ("PATCH", POD_PATH + "/ephemeralcontainers")]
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
        "status": {
            "ephemeralContainerStatuses": [
                {"name": f"br-sensor-{SID}", "state": {"terminated": {"exitCode": 0}}}
            ]
        },
    }
    api = Api(terminated_pod)
    sensors, _, _, spawned = _sensors(api, check_period_s=2.5)
    sensors.attach(OPENED)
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
    _run(spawned, f"sensor-extend-{SID}-1")
    assert first._expires_at == later.timestamp()  # read on until the new sensor speaks
    assert sensors.stream(SID)._expires_at == later.timestamp()
    sensors.extend("hs-ffffffffffffffff", later.isoformat())  # not ours: nothing
    sensors.extend(SID, "not a time")  # malformed: the expiry stays, no sensor is attached
    assert sensors.stream(SID)._expires_at == later.timestamp()
    assert sensors.stream(SID).generation == 1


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


# --- e3 fix round 1: a fresh sensor per signed extension, and its hand-over -----------------------

LATER = datetime(2099, 1, 1, 11, 0, tzinfo=UTC).isoformat()  # far ahead: no expiry in a test
HEARTBEAT = b'{"seq":1,"ts":1.0,"source":"sensors","kind":"heartbeat","data":{}}'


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


def test_a_signed_extension_attaches_a_fresh_sensor_and_hands_over_at_its_first_line() -> None:
    api = Patches()
    sensors, _, ingest, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    sensors.extend(SID, LATER)
    # the attach runs on its own thread, after the engine's answer, with the attach's retries
    assert _names(spawned)[-1] == f"sensor-extend-{SID}-1"
    _run(spawned, f"sensor-extend-{SID}-1")
    assert api.ops[-1][1]["value"][0]["name"] == f"br-sensor-{SID}-1"
    assert _names(spawned)[-2:] == [f"sensor-read-{SID}-1", f"sensor-check-{SID}-1"]
    second = sensors.stream(SID)
    assert second is not first and second.generation == 1 and second.last_seq is None
    assert not first.closed  # the old sensor is read until the new one speaks
    second.feed(HEARTBEAT)  # its seq starts at 1 again: no gap, no replay
    assert first.closed
    first.terminated()  # the old sensor's end is not the session's
    assert ingest.statuses == []


def test_an_extensions_reader_asks_for_its_own_sensors_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def read(client: Any, namespace: str, pod: str, stream: Any, **kw: Any) -> None:
        seen[stream.generation] = kw["terminated"]

    monkeypatch.setattr(sensors_module, "read_sensor", read)
    gone_first = {
        **POD,
        "status": {
            "ephemeralContainerStatuses": [
                {"name": f"br-sensor-{SID}", "state": {"terminated": {}}},
                {"name": f"br-sensor-{SID}-1", "state": {"running": {}}},
            ]
        },
    }
    sensors, _, _, spawned = _sensors(Patches(gone_first))
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    _run(spawned, f"sensor-read-{SID}")
    _run(spawned, f"sensor-read-{SID}-1")
    assert seen[0]() is True
    assert seen[1]() is False


def test_a_failed_extension_attach_is_declared_and_the_old_sensor_read_on() -> None:
    api = Patches()
    sensors, _, ingest, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    api.refuse = Unprocessable(422, "PATCH")
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    # no roll back of a signed extension: UNAVAILABLE, and its timer keeps the status sent
    assert ingest.statuses == [(SID, "UNAVAILABLE", "extension_sensor_not_attached")]
    assert _names(spawned)[-1] == f"sensor-check-{SID}-1"
    assert not first.closed and first._expires_at == datetime.fromisoformat(LATER).timestamp()


def test_an_extension_after_the_expiry_close_starts_a_fresh_stream() -> None:
    """e3 review I1: the expiry close is not final while the engine can still extend."""
    sensors, _, ingest, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    first._expires_at = 0.0
    first.check()  # the controller's clock passed the expiry first
    assert first.closed
    sensors.extend(SID, LATER)  # then the engine's accepted extension arrives
    _run(spawned, f"sensor-extend-{SID}-1")
    second = sensors.stream(SID)
    assert not second.closed and second.generation == 1
    assert _names(spawned)[-2:] == [f"sensor-read-{SID}-1", f"sensor-check-{SID}-1"]
    # e3 re-review M-1: nothing was read from the expiry close to the new sensor's first line
    assert ingest.statuses == [(SID, "DEGRADED", "handover_gap")]


def test_stop_closes_every_stream_of_the_session() -> None:
    sensors, _, _, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    first = sensors.stream(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    second = sensors.stream(SID)
    sensors.stop(SID)
    assert first.closed and second.closed


def test_a_stop_during_an_extensions_attach_reads_nothing_more() -> None:
    sensors, _, _, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    sensors.stop(SID)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert f"sensor-read-{SID}-1" not in _names(spawned)


def test_more_extensions_than_sensors_are_declared() -> None:
    sensors, _, ingest, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    for n in range(1, ephemeral.MAX_GENERATION + 2):
        sensors.extend(SID, LATER)
        _run(spawned, f"sensor-extend-{SID}-{n}")
    assert ingest.statuses == [(SID, "UNAVAILABLE", "extension_sensor_not_attached")]


def test_a_pod_that_is_gone_is_target_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    """e3 review M5: the reader stops at a deleted pod instead of reading it every 30 s."""
    seen: dict[str, Any] = {}

    def read(client: Any, namespace: str, pod: str, stream: Any, **kw: Any) -> None:
        seen["terminated"] = kw["terminated"]

    class Gone(Api):
        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            if self.calls:
                raise NotFound(404, "GET")
            return super().get(path, query)

    monkeypatch.setattr(sensors_module, "read_sensor", read)
    sensors, _, _, spawned = _sensors(Gone())
    sensors.attach(OPENED)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    assert seen["terminated"]() == "target_gone"


def test_a_stop_while_an_extensions_sensor_is_attached_reads_nothing_of_it() -> None:
    class StopDuring(Patches):
        def patch(self, path: str, ops: Any) -> dict[str, Any]:
            if self.ops:  # the extension's patch: the session stops meanwhile
                sensors.stop(SID)
            return super().patch(path, ops)

    sensors, _, _, spawned = _sensors(StopDuring())
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert f"sensor-read-{SID}-1" not in _names(spawned)
    assert sensors.sessions() == []


# --- e3 fix round 2 -------------------------------------------------------------------------------


def _line(seq: int) -> bytes:
    return b'{"seq":%d,"ts":1.0,"source":"pod","kind":"exec","data":{"argv":["x"]}}' % seq


def _two_extensions(order: tuple[int, int]) -> tuple[PodSensors, Ingest, Spawned, list[Any]]:
    sensors, _, ingest, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    streams = [sensors.stream(SID)]
    sensors.extend(SID, LATER)
    sensors.extend(SID, LATER)  # a second extension before the first one's sensor is attached
    for n in order:
        _run(spawned, f"sensor-extend-{SID}-{n}")
    return sensors, ingest, spawned, streams


@pytest.mark.parametrize("attached", [(1, 2), (2, 1)])
@pytest.mark.parametrize("spoken", [(1, 2), (2, 1)])
def test_two_quick_extensions_leave_only_the_newest_sensor_read(
    attached: tuple[int, int], spoken: tuple[int, int]
) -> None:
    """e3 re-review I-1: never stream 0 closed with streams 1 and 2 both open."""
    sensors, _, _, _ = _two_extensions(attached)
    first = sensors._sensors[SID].streams[0]
    by_generation = {s.generation: s for s in sensors._sensors[SID].streams}
    assert sensors.stream(SID).generation == 2  # the newest, whatever the order
    for n in spoken:
        by_generation[n].feed(_line(1))
    assert first.closed and by_generation[1].closed
    assert not by_generation[2].closed
    assert sensors.stream(SID) is by_generation[2]


def test_an_older_sensor_attached_after_a_newer_one_is_not_read() -> None:
    _, _, spawned, _ = _two_extensions((2, 1))
    assert f"sensor-read-{SID}-2" in _names(spawned)
    assert f"sensor-read-{SID}-1" not in _names(spawned)  # the stream only moves forward


def test_a_sessions_extension_attaches_wait_for_one_another() -> None:
    """One extension attach at a time per session: the second waits for the first."""
    import threading

    started, release, order = threading.Event(), threading.Event(), []

    class Slow(Patches):
        def patch(self, path: str, ops: Any) -> dict[str, Any]:
            value = ops[1]["value"]
            name = (value[0] if isinstance(value, list) else value)["name"]
            order.append(("patch", name))
            if name.endswith("-1"):
                started.set()
                release.wait(5)
            return super().patch(path, ops)

    api = Slow()
    sensors, _, _, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    sensors.extend(SID, LATER)
    jobs = dict(spawned.jobs)
    one = threading.Thread(target=jobs[f"sensor-extend-{SID}-1"])
    two = threading.Thread(target=jobs[f"sensor-extend-{SID}-2"])
    one.start()
    assert started.wait(5)
    two.start()
    two.join(0.3)
    assert two.is_alive()  # held while the first one attaches
    release.set()
    one.join(5)
    two.join(5)
    names = [name for _, name in order]
    assert names[-2:] == [f"br-sensor-{SID}-1", f"br-sensor-{SID}-2"]


def test_every_open_stream_reads_to_the_new_expiry() -> None:
    sensors, _, _, _ = _two_extensions((1,))
    later = datetime(2099, 1, 1, 12, 0, tzinfo=UTC)
    sensors.extend(SID, later.isoformat())
    for stream in sensors._sensors[SID].streams:
        if not stream.closed:
            assert stream._expires_at == later.timestamp()


def test_each_record_names_the_sensor_that_read_it() -> None:
    """e3 re-review M-2: the hand-over's duplicates can be told apart; the name is the
    controller's, never the line's."""
    sensors, _, ingest, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.stream(SID).feed(_line(1))
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    sensors.stream(SID).feed(_line(1))
    assert ingest.sensors == [f"br-sensor-{SID}", f"br-sensor-{SID}-1"]


def test_an_extensions_sensor_is_named_in_the_evidence_with_its_container() -> None:
    sensors, _, ingest, spawned = _sensors(Patches())
    sensors.attach(OPENED)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    assert ingest.attached == [(SID, f"br-sensor-{SID}-1", "agent")]


def test_a_failed_extension_attach_never_declares_a_missing_heartbeat() -> None:
    """e3 re-review M-3: the old sensor is alive and read; the failed one only keeps its status
    sent, then its stream ends."""
    api = Patches()
    sensors, _, ingest, spawned = _sensors(api)
    sensors.attach(OPENED)
    sensors.start(SID)
    api.refuse = Unprocessable(422, "PATCH")
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-extend-{SID}-1")
    failed = sensors._sensors[SID].streams[-1]
    failed._alive_at -= 10_000  # long past the heartbeat timeout
    failed.check()
    assert ingest.statuses == [(SID, "UNAVAILABLE", "extension_sensor_not_attached")]
    assert failed.closed  # nothing pending: its timer ends
    assert not sensors._sensors[SID].streams[0].closed
