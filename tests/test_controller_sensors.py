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
from bladerunner.controller.sensors import PodSensors

from bladerunner.controller import sensors as sensors_module
from bladerunner.k8s import ephemeral, sensor_stream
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

    def ingest(self, *args: Any) -> str:
        self.records.append(args)
        return "events/000001"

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
    sensors, _, _, _ = _sensors()
    sensors.attach(OPENED)
    sensors.start(SID)
    later = datetime(2026, 12, 12, 11, 0, tzinfo=UTC)
    sensors.extend(SID, later.isoformat())
    assert sensors.stream(SID)._expires_at == later.timestamp()
    sensors.extend("hs-ffffffffffffffff", later.isoformat())  # not ours: nothing
    sensors.extend(SID, "not a time")  # malformed: the expiry stays
    assert sensors.stream(SID)._expires_at == later.timestamp()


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
