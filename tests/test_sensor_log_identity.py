# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Whose log is read (TASK-026, security review C-I1).

``pods/log`` names a pod and a container, never a uid, and does not say whether the container is
ephemeral. Whoever can write pods in the namespace could delete the target, make another with the
same name and a **normal** container ``br-sensor-<session>``, and speak as the sensor."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from bladerunner.k8s import ephemeral, sensor_stream
from bladerunner.k8s.client import NotFound, TransportError
from bladerunner.k8s.sensor_stream import SensorStream
from tests.test_controller_sensors import (
    HEARTBEAT,
    IMAGE,
    LATER,
    OPENED,
    POD,
    SID,
    Ingest,
    Spawned,
    _run,
    _sensors,
)

LIVE = {**OPENED, "expires_at": LATER}  # no expiry in a test
UID = POD["metadata"]["uid"]
OTHER_UID = "99999999-0000-4000-8000-000000000009"
GONE = (SID, "UNAVAILABLE", "target_gone")


def _line(seq: int, who: str) -> bytes:
    return json.dumps(
        {"seq": seq, "ts": 1.0, "source": "pod", "kind": "exec", "data": {"argv": [who]}}
    ).encode()


def _with_sensor(generation: int = 0, **state: Any) -> dict[str, Any]:
    """The target pod with its sensors 0 to ``generation``, the last in ``state``."""
    names = [ephemeral.sensor_name(SID, n) for n in range(generation + 1)]
    pod: dict[str, Any] = copy.deepcopy(dict(POD))
    pod["spec"]["ephemeralContainers"] = [{"name": n, "image": IMAGE} for n in names]
    pod["status"]["ephemeralContainerStatuses"] = [
        {"name": n, "state": {"terminated": {"exitCode": 0}}} for n in names[:-1]
    ] + [{"name": names[-1], "state": state or {"running": {}}}]
    return pod


def _impostor(generation: int = 0, uid: str = OTHER_UID) -> dict[str, Any]:
    """The same name, another pod: a normal container has the sensor's name."""
    pod: dict[str, Any] = copy.deepcopy(dict(POD))
    pod["metadata"]["uid"] = uid
    name = ephemeral.sensor_name(SID, generation)
    pod["spec"]["containers"].append({"name": name, "image": "evil"})
    pod["status"]["containerStatuses"].append({"name": name, "state": {"running": {}}})
    return pod


class Cluster:
    """An API whose pod changes while its log is read: each connection is a function that gives
    lines and may change ``pod`` (an exception as ``pod`` is what reading it raises)."""

    def __init__(self, *connections: Callable[[], Iterator[bytes]]) -> None:
        self.pod: Any = copy.deepcopy(dict(POD))
        self.connections = list(connections)
        self.opened = 0

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        if path == "/api/v1/namespaces/agents":
            return {"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}
        if isinstance(self.pod, Exception):
            raise self.pod
        return copy.deepcopy(self.pod)  # type: ignore[no-any-return]

    def patch(self, path: str, ops: Any) -> dict[str, Any]:
        value = ops[1]["value"]
        added = value[0] if isinstance(value, list) else value
        self.pod["spec"].setdefault("ephemeralContainers", []).append(added)
        self.pod["status"].setdefault("ephemeralContainerStatuses", []).append(
            {"name": added["name"], "state": {"running": {}}}
        )
        return {}

    def stream_lines(self, *args: Any, **kwargs: Any) -> Iterator[bytes]:
        self.opened += 1
        if not self.connections:
            raise TransportError("GET failed: no more connections")
        yield from self.connections.pop(0)()


def _read(cluster: Cluster, monkeypatch: pytest.MonkeyPatch) -> Ingest:
    """Attach, start and read the session's sensor with the real reader, without its pauses. The
    reading ends by itself: at the latest, when the log cannot be had ``UNAVAILABLE_AFTER``
    times."""
    _unpaused(monkeypatch)
    sensors, _, ingest, spawned = _sensors(cluster)  # type: ignore[arg-type]
    sensors.attach(LIVE)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    return ingest


def _unpaused(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: dict[int, int] = {}

    def wait(self: SensorStream, seconds: float) -> bool:
        waits[id(self)] = waits.get(id(self), 0) + 1
        return self.closed or waits[id(self)] >= sensor_stream.UNAVAILABLE_AFTER

    monkeypatch.setattr(SensorStream, "wait", wait)


def _said(ingest: Ingest) -> list[str]:
    return [record[3]["argv"][0] for record in ingest.records if record[2] == "exec"]


def test_a_pod_made_again_with_a_container_named_as_the_sensor_is_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def genuine() -> Iterator[bytes]:
        yield _line(1, "real")
        cluster.pod = _impostor()

    def forged() -> Iterator[bytes]:
        yield _line(1, "real")
        yield _line(2, "FORGED")

    cluster = Cluster(genuine, forged)
    ingest = _read(cluster, monkeypatch)
    assert _said(ingest) == ["real"]
    assert ingest.statuses == [GONE]
    assert cluster.opened == 1


def test_a_pod_swapped_between_the_check_and_the_connection_is_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pod is looked at again once the log is open, before any line is taken."""

    def forged() -> Iterator[bytes]:
        cluster.pod = _impostor()
        yield HEARTBEAT
        yield _line(2, "FORGED")

    cluster = Cluster(forged)
    ingest = _read(cluster, monkeypatch)
    assert ingest.records == []  # no heartbeat either
    assert ingest.statuses == [GONE]


def test_a_normal_container_with_the_sensors_name_is_never_the_sensor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whatever the uid says: only an ephemeral container is the sensor."""

    def forged() -> Iterator[bytes]:
        cluster.pod = _impostor(uid=UID)
        yield _line(1, "FORGED")

    ingest = _read(cluster := Cluster(forged), monkeypatch)
    assert ingest.records == []
    assert ingest.statuses == [GONE]


def test_no_line_is_taken_while_the_pod_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unreadable is not "the same pod": nothing is recorded, and the loss is declared."""

    def unknown() -> Iterator[bytes]:
        cluster.pod = TransportError("GET failed: TimeoutError")
        yield _line(1, "FORGED")

    cluster = Cluster(unknown, unknown, unknown)
    ingest = _read(cluster, monkeypatch)
    assert ingest.records == []
    assert ingest.statuses == [(SID, "UNAVAILABLE", "stream_unavailable")]
    assert cluster.opened == 1  # the log of a pod nobody can read is not even asked for


@pytest.mark.parametrize("metadata", [None, {}, {"uid": 7}, "x"])
def test_a_pod_without_a_uid_is_not_known_to_be_the_target(
    monkeypatch: pytest.MonkeyPatch, metadata: Any
) -> None:
    def forged() -> Iterator[bytes]:
        cluster.pod = {**_with_sensor(), "metadata": metadata}
        yield _line(1, "FORGED")

    cluster = Cluster(forged)
    ingest = _read(cluster, monkeypatch)
    assert ingest.records == []
    assert ingest.statuses == [(SID, "UNAVAILABLE", "stream_unavailable")]


def test_a_pod_that_comes_back_readable_is_read_on(monkeypatch: pytest.MonkeyPatch) -> None:
    def blip() -> Iterator[bytes]:
        kept, cluster.pod = cluster.pod, TransportError("GET failed: TimeoutError")
        pods.append(kept)
        yield _line(1, "real")

    def back() -> Iterator[bytes]:
        yield _line(1, "real")

    pods: list[Any] = []
    cluster = Cluster(blip, back)
    _unpaused(monkeypatch)
    sensors, _, ingest, spawned = _sensors(cluster)  # type: ignore[arg-type]
    waited = SensorStream.wait

    def wait(self: SensorStream, seconds: float) -> bool:
        cluster.pod = pods[0]
        return waited(self, seconds)

    monkeypatch.setattr(SensorStream, "wait", wait)
    sensors.attach(LIVE)
    sensors.start(SID)
    _run(spawned, f"sensor-read-{SID}")
    assert _said(ingest) == ["real"]


def test_an_open_log_is_looked_at_again_while_it_lasts() -> None:
    """A connection can be held open past the end of its pod: what it gives then is not taken."""
    now, gone = [0.0], [False]
    taken: list[Any] = []
    statuses: list[Any] = []
    stream = SensorStream(
        SID, lambda *a: taken.append(a), lambda *a: statuses.append(a), clock=lambda: now[0]
    )

    class Held:
        def stream_lines(self, *args: Any, **kwargs: Any) -> Iterator[bytes]:
            yield _line(1, "real")
            gone[0] = True
            now[0] += sensor_stream.CHECK_PERIOD_S
            yield _line(2, "after")

    sensor_stream.read_sensor(
        Held(),
        "agents",
        "agent-0",
        stream,
        confirm=lambda: "target_gone" if gone[0] else None,
        clock=lambda: now[0],
        pause=lambda s: True,
    )
    assert [record[3] for record in taken] == [{"argv": ["real"]}]
    assert statuses == [GONE]


def test_an_open_log_is_not_looked_at_for_every_line() -> None:
    asked: list[int] = []
    stream = SensorStream(SID, lambda *a: None, lambda *a: None)

    class Busy:
        def stream_lines(self, *args: Any, **kwargs: Any) -> Iterator[bytes]:
            yield from (_line(n, "x") for n in range(1, 500))

    def confirm() -> None:
        asked.append(1)

    sensor_stream.read_sensor(
        Busy(),
        "agents",
        "agent-0",
        stream,
        confirm=confirm,
        clock=lambda: 0.0,
        pause=lambda s: True,
    )
    assert len(asked) == 2  # before the connection, and once it is open


def _handed_over(cluster: Cluster, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Ingest, Spawned]:
    """An extended session whose first sensor ended, and whose next is to be attached."""
    _unpaused(monkeypatch)
    sensors, _, ingest, spawned = _sensors(cluster)  # type: ignore[arg-type]
    sensors.attach(LIVE)
    sensors.start(SID)
    sensors.extend(SID, LATER)
    _run(spawned, f"sensor-read-{SID}")
    return sensors, ingest, spawned


def _ends(cluster: Cluster) -> Iterator[bytes]:
    yield _line(1, "real")
    cluster.pod = _with_sensor(0, terminated={"exitCode": 0})


def test_an_extensions_sensor_is_read_only_from_the_pod_it_was_attached_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forged() -> Iterator[bytes]:
        cluster.pod = _impostor(1)
        yield _line(1, "FORGED")

    cluster = Cluster(lambda: _ends(cluster), forged)
    _, ingest, spawned = _handed_over(cluster, monkeypatch)
    _run(spawned, f"sensor-extend-{SID}-1")
    _run(spawned, f"sensor-read-{SID}-1")
    assert _said(ingest) == ["real"]
    assert ingest.statuses == [(SID, "DEGRADED", "handover_gap_1"), GONE]


@pytest.mark.parametrize("found", [_impostor(), NotFound(404, "GET")], ids=["again", "gone"])
def test_an_extensions_sensor_never_joins_another_pod(
    monkeypatch: pytest.MonkeyPatch, found: Any
) -> None:
    """The hunt is of one pod: one made again under its name is not followed into."""
    cluster = Cluster(lambda: _ends(cluster))
    _, ingest, spawned = _handed_over(cluster, monkeypatch)
    cluster.pod = found
    _run(spawned, f"sensor-extend-{SID}-1")
    assert ingest.statuses == [(SID, "DEGRADED", "handover_gap_1"), GONE]
    assert ingest.attached == []
    if isinstance(found, dict):
        assert "ephemeralContainers" not in cluster.pod["spec"]


def test_a_pod_made_again_never_has_the_first_sensors_successor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pod made again whose status says "terminated" does not end the sensor with exit 0."""

    def swapped() -> Iterator[bytes]:
        yield _line(1, "real")
        cluster.pod = _with_sensor(0, terminated={"exitCode": 0})
        cluster.pod["metadata"]["uid"] = OTHER_UID

    cluster = Cluster(swapped)
    _, ingest, spawned = _handed_over(cluster, monkeypatch)
    assert ingest.statuses == [GONE]
    assert not any(name.startswith("sensor-extend-") for name, _ in spawned.jobs)
