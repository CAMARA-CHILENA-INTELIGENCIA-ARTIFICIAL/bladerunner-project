# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Every pair of source and type that the product writes is one the detectors' reader knows.

A pair the reader does not know is a gap, never ignored: if the product itself wrote one in each
session, no session could ever be proven (it happened: ``(pod, sensor_report)``). So each writer
is found in the source, and what the pod sensor says goes through the real path."""

from __future__ import annotations

import ast
import importlib
import json
from pathlib import Path

import pytest

from bladerunner.controller.operator import DECLARED
from bladerunner.hunt import session as session_module
from bladerunner.hunt.detectors.coverage import CoverageReport, assess
from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.events.normalizer import REGISTERED_PAIRS
from tests.detector_events import SENSOR, Timeline, started
from tests.detector_hunt import real_hunt

SRC = Path(__file__).resolve().parent.parent / "src"
WRITERS = frozenset(
    {"_write", "_observe", "_write_about_sensor", "_send", "emit", "_record_rejection"}
)
# Writers that are handed the pair: whoever hands it is found by itself, or is the sensor's line
# (``test_what_the_pod_sensor_says_is_known_to_the_reader``) or the controller's.
HANDED = {
    "bladerunner.hunt.engine_gate": 1,  # engine_record: tests/test_policy_static.py
    "bladerunner.hunt.sensor_limits": 1,  # _write_about_sensor writes the type it is given
    "bladerunner.hunt.session": 1,  # _store: ``record`` hands its pair on
    "bladerunner.k8s.sensor_stream": 2,  # an inventory, and any other line of the pod's
}


def _known(module: object, node: ast.expr) -> list[object]:
    """What ``node`` can be, or ``[None]`` if only the run says it."""
    if isinstance(node, ast.IfExp):
        return _known(module, node.body) + _known(module, node.orelse)
    if isinstance(node, ast.Constant):
        return [node.value]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return [getattr(getattr(module, node.value.id, None), node.attr, None)]
    return [getattr(module, node.id, None)] if isinstance(node, ast.Name) else [None]


def _written() -> tuple[set[tuple[object, object]], dict[str, int]]:
    """The pairs each writer of the product names, and how many calls name none, by module."""
    pairs: set[tuple[object, object]] = set()
    handed: dict[str, int] = {}
    files = [*(SRC / "bladerunner" / "hunt").glob("*.py")]
    files += [SRC / "bladerunner" / "k8s" / "sensor_stream.py"]
    files += [SRC / "bladerunner" / "podsensor" / "sensor.py"]
    for path in files:
        if path.name == "evidence.py":  # its ``_write`` is of files
            continue
        name = ".".join(path.relative_to(SRC).with_suffix("").parts)
        module = importlib.import_module(name)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in WRITERS
            ):
                continue
            args = node.args
            if node.func.attr == "_record_rejection":
                sources, kinds = [session_module._SESSION], _known(module, args[0])
            elif node.func.attr == "_write_about_sensor":
                sources, kinds = [session_module._SENSORS], _known(module, args[0])
            else:
                sources, kinds = _known(module, args[0]), _known(module, args[1])
            kinds = [kind if type(kind) is str else None for kind in kinds]
            sources = [source if type(source) is str else None for source in sources]
            if sources == [session_module._SESSION]:  # every event of the session is classified
                pairs |= {(sources[0], kind) for kind in kinds if kind is not None}
            elif None in kinds or None in sources:
                handed[name] = handed.get(name, 0) + 1
            else:
                pairs |= {(source, kind) for source in sources for kind in kinds}
    return pairs, handed


def test_every_pair_the_product_writes_is_known_to_the_reader() -> None:
    pairs, handed = _written()
    # The sensor's own lines are recorded under the source ``pod`` (``k8s.sensor_stream``).
    lines = {("sensors", "heartbeat")}
    unknown = {
        pair
        for pair in pairs - lines
        if pair not in REGISTERED_PAIRS
        and not (pair[0] == "session" and pair[1] in session_module._SESSION_TYPES)
    }
    assert unknown == set()
    assert handed == HANDED
    assert {
        ("pod", "exec"),
        ("pod", "net"),
        ("pod", "inventory"),
        ("pod", "heartbeat"),
        ("pod", "sensor_report"),
        ("sensors", "sensor_status"),
        ("sensors", "limit_exceeded"),
        ("detectors", "verdict"),
        ("session", "release_started"),
        ("session", "transition"),
    } <= pairs


def report(events: list[ReadEvent]) -> CoverageReport:
    last = max(events, key=lambda event: event.seq)
    return assess(events, head_seq=last.seq, head_sha256=last.sha256)


def test_what_the_pod_sensor_says_is_known_to_the_reader(tmp_path: Path) -> None:
    inventory = {
        "processes": [{"pid": 7, "uid": 1000, "state": "S", "start": 1, "threads": 1}],
        "processes_total": 1,
        "connections": [],
        "connections_total": 0,
        "truncated": False,
    }
    net = {"dst": "10.0.0.9", "port": 9000, "proto": "tcp", "state": "ESTABLISHED"}
    with real_hunt(tmp_path) as hunt:
        hunt.say("sensor_status", {"sensor": "pod", "status": "AVAILABLE", "reason": "polling"})
        hunt.say("exec", {"argv": ["ls"], "pid": 7, "uid": 1000})
        hunt.say("net", net)
        assert hunt.say("inventory", inventory) == "recorded"
        hunt.beat()
        events = hunt.read()
        assert {event.type for event in events if event.source == "pod"} == {
            "sensor_report",
            "exec",
            "net",
            "inventory",
            "heartbeat",
        }
        assert [event.gap for event in events if event.gap is not None] == []
        assert report(events).gaps == ()


def test_a_pair_the_reader_does_not_know_is_still_a_gap(tmp_path: Path) -> None:
    with real_hunt(tmp_path) as hunt:
        event = {"v": 1, "source": "pod", "type": "sensor_reports", "fields": {}, "signals": []}
        hunt.rig.sessions.record(
            hunt.session_id, "pod", "sensor_reports", {**event, "limits_hit": []}
        )
        hunt.beat()
        assert report(hunt.read()).gaps == ("unregistered_pair",)


@pytest.mark.parametrize(("status", "code"), sorted(DECLARED))
def test_every_status_the_controller_declares_is_a_gap(status: str, code: str) -> None:
    line = started()
    line.status(SENSOR, status, code, 10)
    line.heartbeat(30)
    gaps = report(line.events).gaps
    assert f"sensor_{status.lower()}" in gaps


# --- A sensor is there by the session's word only -------------------------------------------


@pytest.mark.parametrize("status", ["DEGRADED", "UNAVAILABLE", "AVAILABLE ", "available", 7])
def test_the_sensors_own_words_can_only_take_away(status: object) -> None:
    line = started()
    line.observation("pod", "sensor_report", {"status": status, "reason": "x"}, 5)
    line.heartbeat(30)
    assert not report(line.events).complete


def test_the_sensors_own_available_starts_nothing() -> None:
    line = Timeline()
    line.opened()
    line.observation("pod", "sensor_report", {"status": "AVAILABLE", "reason": "x"}, 1)
    line.heartbeat(30)
    line.heartbeat(60)
    assert "no_sensor_attached" in report(line.events).gaps


@pytest.mark.parametrize("kind", ["observation_gap", "record_rejected", "engine_restarted"])
def test_what_the_session_says_it_lost_is_a_gap(kind: str) -> None:
    line = started()
    lost = line.session(kind, {"reason": "the observation was interrupted"}, 5)
    line.heartbeat(30)
    result = report(line.events)
    assert result.gaps == ("evidence_lost",)
    assert lost.seq in [ref.seq for ref in result.citations]


def test_the_evidence_of_an_engine_without_the_pods_uid_is_still_proven() -> None:
    # As the arena's first runs on kind: the transition named the sensor and its container only.
    line = Timeline()
    line.opened()
    detail = f"sensor={SENSOR} target_container=agent"
    line.session("transition", {"event": "sensors_ready", "detail": detail}, 1)
    line.heartbeat(30)
    assert report(line.events).complete


def test_the_schema_of_the_report_is_text_of_the_suspects_pod() -> None:
    assert REGISTERED_PAIRS[("pod", "sensor_report")] == {"status", "reason"}
    folder = SRC / "bladerunner" / "hunt" / "events" / "schemas"
    node = json.loads((folder / "event.v1.json").read_bytes())["$defs"]["fields_sensor_report"]
    slot = {"$ref": "#/$defs/text_slot"}
    assert node["properties"] == {"status": slot, "reason": slot}
