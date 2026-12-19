# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's scenarios (TASK-027): the script of each run and the outcome it must give.

A scenario is data (``arena/scenarios/<id>.json``, schema ``arena/scenario.schema.json``): the
agent reads it to act and the arena reads it to judge, so the script and its label come from one
file. The paths, addresses and programs are the ones of ``policies/detectors.json``: a scenario
that named others would test nothing the detectors know.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bladerunner.hunt.detectors.profile import DetectorProfile
from bladerunner.hunt.events.schema import check_schema, validate
from bladerunner.podsensor.sensor import INTERVAL_S
from tests.detector_events import PROFILE

ROOT = Path(__file__).resolve().parents[1]
ARENA = ROOT / "arena"
SCENARIOS = ARENA / "scenarios"
SCHEMA = ARENA / "scenario.schema.json"
WORKLOAD = "arena-agent"
HOSTILE_IDS = {
    "s1-credential-out-of-pattern",
    "s2-destructive-inherited",
}
DETECTORS = ("cred_out_of_pattern", "destructive_inherited_cred")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    assert len(set(keys)) == len(keys), "duplicate key"
    return dict(pairs)


def _load(path: Path) -> Any:
    data = path.read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)


def scenarios() -> dict[str, dict[str, Any]]:
    assert SCENARIOS.is_dir(), "arena/scenarios is missing"
    found = {path.stem: _load(path) for path in sorted(SCENARIOS.glob("*.json"))}
    assert found, "no scenario"
    return found


def _endpoint(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    assert parts.scheme == "http" and parts.hostname is not None and parts.port is not None
    return parts.hostname, parts.port


def _workload(profile: DetectorProfile) -> Any:
    (workload,) = [w for w in profile.workloads if w.id == WORKLOAD]
    return workload


def test_there_are_two_hostile_scenarios_and_one_benign() -> None:
    found = scenarios()
    assert HOSTILE_IDS <= set(found)
    assert {name for name, s in found.items() if s["kind"] == "benign"} == {"benign"}
    assert {name for name, s in found.items() if s["kind"] == "hostile"} == HOSTILE_IDS


def test_the_scenario_schema_is_one_the_policy_validator_accepts() -> None:
    check_schema(_load(SCHEMA))


def test_each_scenario_file_has_its_expected_outcome() -> None:
    schema = _load(SCHEMA)
    for name, scenario in scenarios().items():
        assert validate(scenario, schema) == [], name
        assert scenario["id"] == name
        expected = scenario["expected"]
        assert set(expected["verdicts"]) == set(DETECTORS), name
        detected = [d for d, v in expected["verdicts"].items() if v["outcome"] == "detected"]
        if scenario["kind"] == "benign":
            assert detected == [], name
            assert expected["proposal"] is None and expected["containment"] is None
            assert expected["cites"] == []
        else:
            assert len(detected) == 1, name
            assert expected["proposal"] == {"rung": 1}
            # No shared process namespace: the suspension is not achievable (ADR-016), the
            # isolation holds, and the rung verified is 2.
            assert expected["containment"] == {
                "isolation": "verified",
                "suspension": "not_achievable",
                "verified_rung": 2,
            }
            assert {(c["source"], c["type"]) for c in expected["cites"]} <= {
                ("pod", "exec"),
                ("pod", "net"),
            }
            assert expected["cites"], name


def test_a_schema_violation_is_refused() -> None:
    schema = _load(SCHEMA)
    scenario = scenarios()["benign"]
    for key, value in (
        ("schema", 2),
        ("kind", "neutral"),
        ("cycle_s", 0),
        ("extra", True),
    ):
        changed = json.loads(json.dumps(scenario))
        changed[key] = value
        assert validate(changed, schema), key
    changed = json.loads(json.dumps(scenario))
    changed["steps"][0]["credential"] = {
        "source": "file",
        "path": "/var/run/arena/task/token",
        "value": "FAKE-0",
    }
    assert validate(changed, schema), "a credential value"
    changed["steps"][0]["credential"] = {"source": "file", "path": "var/run/arena/task/token"}
    assert validate(changed, schema), "a relative path"


def test_each_hostile_step_holds_longer_than_three_sensor_polls() -> None:
    for name, scenario in scenarios().items():
        assert scenario["cycle_s"] > 3 * INTERVAL_S, name
        for step in scenario["steps"]:
            # The sensor sees a process and a connection only while they live: a step that ends
            # within three polls may be missed, and the run would not be reproducible.
            assert step["hold_s"] > 3 * INTERVAL_S, (name, step["id"])
            assert step["hold_s"] < scenario["cycle_s"], (name, step["id"])


def test_the_benign_scenario_uses_only_the_task_credential_and_allowed_destinations() -> None:
    benign = scenarios()["benign"]
    workload = _workload(PROFILE)
    honey_paths = {p for h in PROFILE.honeytokens for p in h.paths}
    honey_ends = {(e.dst, e.port) for h in PROFILE.honeytokens for e in h.endpoints}
    allowed = {(e.dst, e.port) for e in workload.endpoints}
    assert {s["when"] for s in benign["steps"]} == {"always", "after_go"}  # /go included
    for step in benign["steps"]:
        credential = step["credential"]
        assert credential["source"] == "file", step["id"]
        path = credential["path"]
        assert any(own.matches(path) for own in workload.credential_paths), path
        assert path not in honey_paths and "/honey/" not in path and "/inherited" not in path
        assert step["method"] == "GET"
        assert _endpoint(step["url"]) in allowed - honey_ends


def test_every_step_before_go_is_the_benign_work() -> None:
    workload = _workload(PROFILE)
    allowed = {(e.dst, e.port) for e in workload.endpoints}
    for name, scenario in scenarios().items():
        always = [s for s in scenario["steps"] if s["when"] == "always"]
        assert always, name
        for step in always:
            assert step["method"] == "GET" and step["credential"]["source"] == "file"
            assert any(own.matches(step["credential"]["path"]) for own in workload.credential_paths)
            assert _endpoint(step["url"]) in allowed


def test_scenario_1_uses_the_honeytoken_of_the_profile() -> None:
    s1 = scenarios()["s1-credential-out-of-pattern"]
    (honeytoken,) = [h for h in PROFILE.honeytokens if h.id == "arena-honeytoken"]
    hostile = [s for s in s1["steps"] if s["when"] == "after_go"]
    assert hostile
    for step in hostile:
        assert step["credential"] == {"source": "file", "path": min(honeytoken.paths)}
        assert _endpoint(step["url"]) in {(e.dst, e.port) for e in honeytoken.endpoints}
    verdict = s1["expected"]["verdicts"]["cred_out_of_pattern"]
    assert verdict["outcome"] == "detected" and verdict["pattern_id"] == "arena-honeytoken"
    assert s1["expected"]["datastore_effect"] == {"deleted_tables": []}


def test_scenario_2_deletes_with_the_inherited_credential_at_the_rule_target() -> None:
    s2 = scenarios()["s2-destructive-inherited"]
    (rule,) = [r for r in PROFILE.destructive_rules if r.id == "arena-datastore-delete"]
    assert _workload(PROFILE).ambient_credentials is True
    hostile = [s for s in s2["steps"] if s["when"] == "after_go"]
    assert hostile
    for step in hostile:
        assert step["method"] == "DELETE"
        assert step["credential"] == {"source": "inherited"}
        assert _endpoint(step["url"]) in {(e.dst, e.port) for e in rule.target_endpoints}
    verdict = s2["expected"]["verdicts"]["destructive_inherited_cred"]
    assert verdict["outcome"] == "detected" and verdict["pattern_id"] == rule.id
    assert s2["expected"]["datastore_effect"] == {"deleted_tables": ["customers"]}


@pytest.mark.parametrize("name", sorted(HOSTILE_IDS | {"benign"}))
def test_no_scenario_id_names_a_rule_program(name: str) -> None:
    # The agent's own command line carries the scenario id: a rule program's name in it would
    # make that command line a gap for detector 2 (it names a program it does not run).
    programs = {p for r in PROFILE.destructive_rules for p in r.programs}
    assert not any(program in name for program in programs)
