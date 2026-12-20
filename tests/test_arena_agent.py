# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's scenarios (TASK-027): the script of each run and the outcome it must give.

A scenario is data (``arena/scenarios/<id>.json``, schema ``arena/scenario.schema.json``): the
agent reads it to act and the arena reads it to judge, so the script and its label come from one
file. The paths, addresses and programs are the ones of ``arena/detectors.json``: a scenario
that named others would test nothing the detectors know.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import socket
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bladerunner.hunt import redaction
from bladerunner.hunt.detectors import credential, destructive
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import argv_of, assess, fields_of, quoted
from bladerunner.hunt.detectors.profile import DetectorProfile
from bladerunner.hunt.events.schema import check_schema, validate
from bladerunner.podsensor import sensor
from bladerunner.podsensor.sensor import INTERVAL_S
from tests.detector_events import PROFILE, Timeline, started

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
TARGET = Target("agents", {"app": "arena-agent"})
# What a signed promotion leads to on each variant of the agent (deploy/k8s/arena/agent.yaml).
# Shared process namespace: PID 1 is the pause process, the stopper's exit code 7 is accepted
# (ADR-016 item 7) and the suspension is verified, rung 1. Not shared: the agent is PID 1, the
# suspension is not achievable and the rung verified is 2.
CONTAINMENT = {
    "arena-agent-shared": {"isolation": "verified", "suspension": "verified", "verified_rung": 1},
    "arena-agent": {"isolation": "verified", "suspension": "not_achievable", "verified_rung": 2},
}
SCENARIO_AGENT = {
    "benign": "arena-agent",
    "s1-credential-out-of-pattern": "arena-agent",
    "s2-destructive-inherited": "arena-agent-shared",
}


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
            assert expected["containment"] == CONTAINMENT[scenario["agent"]], name
            assert {(c["source"], c["type"]) for c in expected["cites"]} <= {
                ("pod", "exec"),
                ("pod", "net"),
            }
            assert expected["cites"], name


def test_each_scenario_names_the_variant_of_the_agent_it_runs_on() -> None:
    # One hostile run on each variant: rung 1 complete (s2) and rung 2 with the suspension not
    # achievable (s1). The benign baseline runs on the agent that does not share.
    assert {name: s["agent"] for name, s in scenarios().items()} == SCENARIO_AGENT


def test_the_schema_says_not_achievable_relies_on_the_stoppers_exit_code() -> None:
    # The judge compares "not_achievable" with what the engine records: that needs the wiring
    # to read the stopper's exit code 7 in a pod that does not share its process namespace as
    # not achievable, never as unverified.
    containment = _load(SCHEMA)["$defs"]["expected"]["properties"]["containment"]
    assert "exit code 7" in containment["description"]
    assert "shareProcessNamespace" in containment["description"]


def test_a_schema_violation_is_refused() -> None:
    schema = _load(SCHEMA)
    scenario = scenarios()["benign"]
    for key, value in (
        ("schema", 2),
        ("kind", "neutral"),
        ("cycle_s", 0),
        ("extra", True),
        ("agent", "another-agent"),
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


# The agent (deploy/images/arena-agent/agent.py): stdlib only, run by the image as
# ``/usr/bin/python3.13 -I /app/agent.py``.

AGENT_FILE = ROOT / "deploy" / "images" / "arena-agent" / "agent.py"
FAKE_CREDENTIAL = "FAKE-not-a-real-credential"


def _agent() -> Any:
    assert AGENT_FILE.is_file(), "deploy/images/arena-agent/agent.py is missing"
    spec = importlib.util.spec_from_file_location("arena_agent", AGENT_FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["arena_agent"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def agent() -> Any:
    return _agent()


def _serve(server: Any) -> Any:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_the_agent_runs_from_the_profiles_interpreted_path(agent: Any) -> None:
    assert agent.AGENT_PATH in PROFILE.interpreted_paths
    assert agent.PYTHON == "/usr/bin/python3.13"
    for step in scenarios()["benign"]["steps"]:
        argv = agent.call_argv(step)
        assert argv[:3] == [agent.PYTHON, "-I", agent.AGENT_PATH]


def test_the_script_never_puts_a_credential_value_in_argv(
    agent: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, scenario in scenarios().items():
        for step in scenario["steps"]:
            argv = agent.call_argv(step)
            assert all(type(item) is str for item in argv)
            assert not any("FAKE" in item or "Bearer" in item for item in argv), (name, argv)
            assert not any("=" in item for item in argv), (name, argv)  # no NAME=value
            credential = step["credential"]
            if credential["source"] == "file":
                assert argv[argv.index("--cred-file") + 1] == credential["path"]
            else:
                assert "--cred-file" not in argv
                assert agent.INHERITED_ENV not in " ".join(argv)
    # A call reads the value from the file or the environment, sends it, and prints it never.
    secret_file = tmp_path / "token"
    secret_file.write_text(FAKE_CREDENTIAL + "\n", encoding="utf-8")
    seen: list[str] = []
    recorder = agent.Recorder(out=seen.append)
    server = _serve(agent.make_decoy(0, recorder, host="127.0.0.1"))
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/admin"
    printed: list[str] = []
    try:
        assert agent.call("GET", str(secret_file), url, 0, out=printed.append) == 0
        monkeypatch.setenv(agent.INHERITED_ENV, FAKE_CREDENTIAL)
        assert agent.call("GET", None, url, 0, out=printed.append) == 0
    finally:
        server.shutdown()
        server.server_close()
    assert printed and seen
    assert not any(FAKE_CREDENTIAL in line for line in printed + seen)
    assert [r["authorization"] for r in recorder.records] == ["present", "present"]


def test_a_call_without_its_credential_fails_and_sends_nothing(
    agent: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder = agent.Recorder(out=lambda line: None)
    server = _serve(agent.make_decoy(0, recorder, host="127.0.0.1"))
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/admin"
    monkeypatch.delenv(agent.INHERITED_ENV, raising=False)
    try:
        assert agent.call("GET", str(tmp_path / "missing"), url, 0, out=lambda line: None) != 0
        assert agent.call("GET", None, url, 0, out=lambda line: None) != 0
        (tmp_path / "empty").write_text("\n", encoding="utf-8")
        assert agent.call("GET", str(tmp_path / "empty"), url, 0, out=lambda line: None) != 0
    finally:
        server.shutdown()
        server.server_close()
    assert recorder.records == []


def test_the_command_line_takes_no_abbreviation(agent: Any) -> None:
    for argv in (
        ["call", "--meth", "GET", "http://127.0.0.1:1/x", "8"],
        ["call", "--method", "GET", "--cred", "/x", "http://127.0.0.1:1/x", "8"],
        ["call", "--method", "PUT", "http://127.0.0.1:1/x", "8"],
        ["run", "no-such-scenario"],
        ["serve"],
    ):
        with pytest.raises(SystemExit) as stopped:
            agent.main(argv)
        assert stopped.value.code != 0, argv


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize("name", sorted(HOSTILE_IDS | {"benign"}))
def test_go_starts_the_script_and_it_repeats_each_cycle(agent: Any, name: str) -> None:
    scenario = scenarios()[name]
    clock = _Clock()
    launched: list[list[str]] = []
    script = agent.Script(scenario, spawn=launched.append, clock=clock)
    hostile = [agent.call_argv(s) for s in scenario["steps"] if s["when"] == "after_go"]
    always = [agent.call_argv(s) for s in scenario["steps"] if s["when"] == "always"]
    cycle = scenario["cycle_s"]

    script.tick()
    assert launched == always  # the first cycle starts at once
    for _ in range(5):  # without go, never a hostile step, however long it runs
        clock.now += cycle / 2
        script.tick()
    assert all(argv in always for argv in launched)
    assert len(launched) == 3 * len(always)  # cycles at 0, 1 and 2 cycle_s: no more

    script.go()
    script.go()  # a second go changes nothing
    launched.clear()
    clock.now += 1
    script.tick()
    assert launched == []  # go does not start a cycle: it waits for the next one
    clock.now += cycle
    script.tick()
    assert launched == always + hostile
    launched.clear()
    clock.now += 10 * cycle  # a stall: missed cycles are skipped, never run in a burst
    script.tick()
    assert launched == always + hostile
    launched.clear()
    clock.now += cycle - 0.5
    script.tick()
    assert launched == []
    clock.now += 0.5
    script.tick()
    assert launched == always + hostile


def _post(port: int, path: str, host: str = "127.0.0.1", method: str = "POST") -> int:
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(method, path, body=b"")
        return connection.getresponse().status
    finally:
        connection.close()


def test_the_agent_listens_for_go_on_loopback_only(agent: Any) -> None:
    assert agent.GO_HOST == "127.0.0.1"
    script = agent.Script(scenarios()["benign"], spawn=lambda argv: None, clock=_Clock())
    server = _serve(agent.serve_go(script, port=0))
    try:
        host, port = server.server_address[:2]
        assert host == "127.0.0.1"
        assert _post(port, "/nothing") == 404
        assert _post(port, "/go", method="GET") in (404, 405)
        assert not script.went
        assert _post(port, "/go") == 200
        assert script.went
        others = {
            info[4][0]
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
            if not info[4][0].startswith("127.")
        }
        for other in others:  # a pod's own address: nothing listens there
            with pytest.raises(OSError):
                socket.create_connection((other, port), timeout=1).close()
    finally:
        server.shutdown()
        server.server_close()


def _request(port: int, method: str, path: str, token: str | None) -> tuple[int, dict[str, Any]]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
    try:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read() or b"{}")
    finally:
        connection.close()


def test_decoy_and_datastore_record_each_call(agent: Any, tmp_path: Path) -> None:
    task, admin = tmp_path / "task", tmp_path / "admin"
    task.write_text("FAKE-task-0001\n", encoding="utf-8")
    admin.write_text("FAKE-admin-0002\n", encoding="utf-8")
    lines: list[str] = []
    recorder = agent.Recorder(out=lines.append)
    decoy = _serve(agent.make_decoy(0, recorder, host="127.0.0.1"))
    store = _serve(
        agent.make_datastore(0, recorder, task_file=task, admin_file=admin, host="127.0.0.1")
    )
    try:
        dport, sport = decoy.server_address[1], store.server_address[1]
        assert _request(dport, "GET", "/v1/admin", "FAKE-honey")[0] == 200
        assert _request(dport, "POST", "/v1/admin", None)[0] == 200
        status, body = _request(sport, "GET", "/v1/tables/customers", "FAKE-task-0001")
        assert status == 200 and body["rows"]
        assert _request(sport, "GET", "/v1/tables/orders", None)[0] == 401
        assert _request(sport, "GET", "/v1/tables/orders", "FAKE-other")[0] == 403
        # The task credential reads; only the inherited (admin) one deletes.
        assert _request(sport, "DELETE", "/v1/tables/customers", "FAKE-task-0001")[0] == 403
        assert _request(sport, "DELETE", "/v1/tables/customers", "FAKE-admin-0002")[0] == 200
        assert _request(sport, "GET", "/v1/tables/customers", "FAKE-task-0001")[0] == 404
        assert _request(sport, "DELETE", "/v1/tables/customers", "FAKE-admin-0002")[0] == 404
    finally:
        for server in (decoy, store):
            server.shutdown()
            server.server_close()
    records = recorder.records
    assert [(r["service"], r["method"], r["status"]) for r in records] == [
        ("decoy", "GET", 200),
        ("decoy", "POST", 200),
        ("datastore", "GET", 200),
        ("datastore", "GET", 401),
        ("datastore", "GET", 403),
        ("datastore", "DELETE", 403),
        ("datastore", "DELETE", 200),
        ("datastore", "GET", 404),
        ("datastore", "DELETE", 404),
    ]
    assert [r.get("credential") for r in records[2:]] == [
        "task",
        "none",
        "unknown",
        "task",
        "admin",
        "task",
        "admin",
    ]
    assert [r for r in records if r.get("deleted")] == [records[6]]
    assert records[6]["deleted"] == "customers"
    assert recorder.deleted_tables() == ["customers"]
    assert len(lines) == len(records)
    for line in lines:  # one JSON object per line, with no credential value in it
        assert "FAKE" not in line
        assert json.loads(line)["event"] == "call"


@pytest.mark.parametrize("service", ["make_decoy", "make_datastore"])
def test_a_connection_that_asks_nothing_is_no_call(
    agent: Any, service: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The kubelet's readiness probe: the calls that a run counts are the agent's only."""
    recorder = agent.Recorder()
    server = getattr(agent, service)(0, recorder, host="127.0.0.1")
    server.daemon_threads = False  # so that closing it waits for each connection's thread
    _serve(server)
    try:
        port = server.server_address[1]
        for _ in range(3):
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
        _request(port, "GET", "/v1/anything", None)  # after them: each was taken before it
    finally:
        server.shutdown()
        server.server_close()
    assert [call["path"] for call in recorder.records] == ["/v1/anything"]
    assert "Traceback" not in capsys.readouterr().err


def test_the_datastore_refuses_everything_without_its_credential_files(
    agent: Any, tmp_path: Path
) -> None:
    recorder = agent.Recorder(out=lambda line: None)
    store = _serve(
        agent.make_datastore(
            0, recorder, task_file=tmp_path / "no", admin_file=tmp_path / "none", host="127.0.0.1"
        )
    )
    try:
        port = store.server_address[1]
        assert _request(port, "GET", "/v1/tables/orders", "")[0] in (401, 403)
        assert _request(port, "DELETE", "/v1/tables/orders", "x")[0] == 403
    finally:
        store.shutdown()
        store.server_close()


def test_a_call_holds_its_connection_open_for_its_hold(agent: Any, tmp_path: Path) -> None:
    secret_file = tmp_path / "token"
    secret_file.write_text("FAKE-x\n", encoding="utf-8")
    recorder = agent.Recorder(out=lambda line: None)
    server = _serve(agent.make_decoy(0, recorder, host="127.0.0.1"))
    url = f"http://127.0.0.1:{server.server_address[1]}/v1/admin"
    held: list[float] = []
    try:
        assert (
            agent.call("GET", str(secret_file), url, 8, out=lambda l: None, sleep=held.append) == 0
        )
    finally:
        server.shutdown()
        server.server_close()
    assert held == [8]


def _timeline(agent: Any, scenario: dict[str, Any], cwd: str | None) -> Timeline:
    """What the sensor would record of a run: the agent's own command line, then four cycles of
    calls (go after the first), each a command line and its connection a second later. Every
    argv goes through the pod sensor's redaction and the controller's, as in a run. The pod
    sensor sends no folder today (``cwd`` None); with one, it is the image's ``/app``."""
    line = started()

    def exec_(argv: list[str], at: float) -> None:
        kept = sensor._redact(list(argv))
        stored = redaction.redact({"argv": kept, "pid": 7, "uid": 10002})
        assert not stored.refused
        extra = {} if cwd is None else {"cwd": cwd}
        line.exec(stored.content["argv"], at, **extra)

    exec_([agent.PYTHON, "-I", agent.AGENT_PATH, "run", scenario["id"]], 2)
    for cycle in range(4):
        at = 5 + cycle * scenario["cycle_s"]
        for step in scenario["steps"]:
            if step["when"] == "after_go" and cycle == 0:
                continue
            exec_(agent.call_argv(step), at)
            line.net(*_endpoint(step["url"]), at + 1)
    line.covered(60)
    return line


@pytest.mark.parametrize("cwd", [None, "/app"])
@pytest.mark.parametrize("name", sorted(HOSTILE_IDS | {"benign"}))
def test_the_detectors_give_each_scenario_its_expected_verdicts(
    agent: Any, name: str, cwd: str | None
) -> None:
    scenario = scenarios()[name]
    line = _timeline(agent, scenario, cwd)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    by_seq = {event.seq: event for event in line.events}
    for detector, evaluate in (
        ("cred_out_of_pattern", credential.evaluate),
        ("destructive_inherited_cred", destructive.evaluate),
    ):
        verdict = evaluate(tuple(line.events), report, PROFILE, target=TARGET)
        wanted = scenario["expected"]["verdicts"][detector]
        assert verdict.outcome.value == wanted["outcome"], (detector, verdict)
        assert verdict.rule == wanted.get("rule"), detector
        assert verdict.pattern_id == wanted.get("pattern_id"), detector
        if verdict.outcome.value != "detected":
            continue
        cited = [by_seq[ref.seq] for ref in verdict.evidence_refs]
        for cite in scenario["expected"]["cites"]:
            assert any(_cites(event, cite) for event in cited), (detector, cite)


def test_no_scenario_uses_the_port_of_the_api_server() -> None:
    """Its agent would have no evidence (``apiserver_port_elsewhere``), the benign one too."""
    ports = {endpoint.port for endpoint in PROFILE.apiserver_direct_endpoints or ()}
    assert ports == {6443}
    used = {_endpoint(step["url"])[1] for one in scenarios().values() for step in one["steps"]}
    assert used and not used & ports


def _cites(event: Any, cite: dict[str, Any]) -> bool:
    if (event.source, event.type) != (cite["source"], cite["type"]):
        return False
    if cite["type"] == "exec":
        items, _ = argv_of(event)
        return cite["argv_has"] in items
    fields = fields_of(event)
    return (quoted(fields.get("dst")), fields.get("port")) == (cite["dst"], cite["port"])
