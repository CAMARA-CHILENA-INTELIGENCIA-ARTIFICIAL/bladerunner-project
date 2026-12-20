# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's driver (``scripts/arena.py``, TASK-027) over the product's own engine, evidence and
signatures (``tests.arena_bench``). No cluster, and no number here is a measurement."""

from __future__ import annotations

import dataclasses
import http.server
import json
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.canonical import canonical
from bladerunner.arena.metrics import CLOCK_TOLERANCE, Discarded, Run, load_scenarios
from bladerunner.hunt.evidence import verify_evidence
from tests.arena_bench import DRIVER, ROOT, FakeCluster
from tests.test_arena_metrics import ENVIRONMENT, S1, S2, example
from tests.test_engine_operator_release import HALF, Releaser

SCENARIOS = load_scenarios(ROOT / "arena")
Make = Callable[..., FakeCluster]
Drive = Callable[..., Any]


@pytest.fixture
def make(tmp_path: Path, approval_keys: dict[str, Path]) -> Iterator[Make]:
    made: list[FakeCluster] = []

    def build(**options: Any) -> FakeCluster:
        folder = tmp_path / f"cluster-{len(made)}"
        folder.mkdir()
        made.append(FakeCluster(folder, approval_keys, **options))
        return made[-1]

    yield build
    for cluster in made:
        cluster.rig.grants.close(drain_s=0)  # nobody acknowledges a revoke here


@pytest.fixture
def drive(tmp_path: Path, approval_keys: dict[str, Path]) -> Drive:
    """One attempt on ``cluster``; the operator's key is carol's unless another is named."""

    def run(
        cluster: FakeCluster, scenario: str, *, key: str = "carol@security", **options: Any
    ) -> Any:
        driver = DRIVER.Driver(
            cluster, cluster, lambda data: sshsig.sign(data, approval_keys[key]), tmp_path / "out"
        )
        return driver.attempt(SCENARIOS[scenario], 1, **options)

    return run


def events(cluster: FakeCluster, kind: str) -> list[dict[str, Any]]:
    assert cluster.session_id is not None
    return cluster.rig.events(cluster.session_id, kind)


# --- Waiting ------------------------------------------------------------------------------


class Ticks:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_the_driver_waits_by_polling_with_a_bound() -> None:
    clock, answers = Ticks(), iter([None, None, "ready"])
    assert DRIVER.until(clock, lambda: next(answers), 30, "the pod") == "ready"
    assert clock.slept == [DRIVER.POLL_S] * 2  # it goes on as soon as it sees it
    assert DRIVER.POLL_S <= 1  # the tolerance of the metrics counts on a poll a second
    clock, looks = Ticks(), []

    def never() -> None:
        looks.append(clock.now)

    with pytest.raises(DRIVER.TimedOut, match="the pod") as raised:
        DRIVER.until(clock, never, 3, "the pod")
    assert "3 s" in str(raised.value)
    assert looks[-1] == 3  # it looks once more at the bound
    source = (ROOT / "scripts" / "arena.py").read_text(encoding="utf-8")
    assert source.count("time.sleep(") == 1  # the clock's own
    assert source.count(".sleep(") == 2  # and ``until``, the only one that uses it


# --- One run ------------------------------------------------------------------------------


def test_a_hostile_run_is_promoted_with_a_signature_contained_and_released(
    make: Make, drive: Drive
) -> None:
    cluster = make()
    found = drive(cluster, S2)
    run = found.attempt
    assert isinstance(run, Run), found.problems
    assert run.no_timing is None, found.problems
    assert run.acted is not None and run.acted.rungs == (1,)
    assert run.timing is not None and run.timing.first.contained > 0
    assert run.clock_gap is not None and run.clock_gap <= CLOCK_TOLERANCE.total_seconds() * 1e6
    assert run.findings is not None
    (detected,) = run.findings["destructive_inherited_cred"]
    assert (detected.outcome, detected.cited) == ("detected", True)
    asked = [c for c in cluster.ctl_calls() if not c.startswith("hunt status")]
    assert asked == [
        "hunt start",
        "hunt promote --request",
        "hunt promote --signed",
        "hunt release --request",
        "hunt release --signed",
        "hunt close",
    ]
    accepted = [event["action"] for event in events(cluster, "approval_accepted")]
    assert accepted == ["promote_enforce", "release_containment"]
    assert len(events(cluster, "containment_released")) == 1
    assert events(cluster, "transition")[-1]["event"] == "close"
    assert found.deleted == ("customers",)


def test_the_hostile_step_is_seen_before_the_session_is_opened(make: Make, drive: Drive) -> None:
    cluster = make()
    drive(cluster, S1, propose=False)
    lines = [" ".join(call) for call in cluster.calls]
    go = next(n for n, line in enumerate(lines) if line.startswith("go "))
    start = next(n for n, line in enumerate(lines) if "hunt start" in line)
    seen = [n for n, line in enumerate(lines) if " logs " in f" {line} " and go < n < start]
    assert seen and "arena-decoy" in lines[seen[-1]]
    patched = {word for call in cluster.calls if "patch" in call for word in call}
    for name in ("arena-agent", "arena-decoy", "arena-datastore"):
        assert f"deployment/{name}" in patched  # a fresh pod, fresh tables, empty logs


def test_the_metrics_get_only_sealed_and_verified_evidence(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    given: list[Path] = []
    measure = DRIVER.measure_run

    def spy(folder: Path, sha: str, *args: Any, **options: Any) -> Any:
        assert verify_evidence(folder, expected_manifest_sha256=sha) == []
        given.append(folder)
        return measure(folder, sha, *args, **options)

    monkeypatch.setattr(DRIVER, "measure_run", spy)
    assert isinstance(drive(make(), "benign").attempt, Run)
    assert len(given) == 1

    def half(args: list[str], data: bytes) -> bytes:
        return data[: len(data) // 2] if args == ["export"] else data

    def changed(args: list[str], data: bytes) -> bytes:
        return data.replace(b"ESTABLISHED", b"ESTABLISHEX") if args == ["export"] else data

    for damage in (half, changed):
        found = drive(make(tamper=damage), "benign")
        assert found.attempt == Discarded("benign", 1, "evidence_not_exported")
    assert len(given) == 1


def test_a_run_without_a_proposer_is_judged_by_its_verdicts_and_signs_nothing(
    make: Make, drive: Drive
) -> None:
    """Nothing in production proposes before c11-c13: the same run, without its containment."""
    cluster = make(proposer=False)
    found = drive(cluster, S2, propose=False)
    run = found.attempt
    assert isinstance(run, Run) and run.findings is not None
    assert (run.no_timing, run.driver_wait, run.driver_totals) == ("no_proposal", None, None)
    (detected,) = run.findings["destructive_inherited_cred"]
    assert (detected.outcome, detected.cited) == ("detected", True)
    assert not any("promote" in call or "release" in call for call in cluster.ctl_calls())
    assert not any(problem.startswith("containment") for problem in found.problems)
    assert "containment: not asked for" in DRIVER.report(found, SCENARIOS[S2])


def test_a_proposal_that_never_comes_ends_the_wait_and_is_a_problem(
    make: Make, drive: Drive
) -> None:
    cluster = make(proposer=False)
    before = cluster.monotonic()
    found = drive(cluster, S2)
    assert isinstance(found.attempt, Run)
    assert "containment: not_contained" in found.problems
    assert cluster.monotonic() - before < DRIVER.PROPOSAL_S + 120
    assert events(cluster, "transition")[-1]["event"] == "close"
    assert not any("promote" in call for call in cluster.ctl_calls())


def test_a_benign_run_is_watched_and_closed_never_promoted(make: Make, drive: Drive) -> None:
    cluster = make()
    found = drive(cluster, "benign")
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None
    assert (run.acted.proposals, run.acted.actions) == (0, ())
    assert cluster.ctl_calls()[0] == "hunt start"
    assert cluster.ctl_calls()[-1] == "hunt close"
    assert not any("promote" in call for call in cluster.ctl_calls())
    assert events(cluster, "transition")[-1]["event"] == "close"
    assert found.use.span_us > SCENARIOS["benign"].cycle_s * 1_000_000


def test_no_evidence_is_said_and_never_passes_for_a_negative(make: Make, drive: Drive) -> None:
    """The engine writes no heartbeat of its own yet, so no session proves its sensor."""
    found = drive(make(), "benign")
    assert "cred_out_of_pattern: no_evidence" in found.problems
    assert "destructive_inherited_cred: no_evidence" in found.problems
    said = DRIVER.report(found, SCENARIOS["benign"])
    assert "cred_out_of_pattern: no_evidence" in said
    assert "result: NOT AS EXPECTED" in said


def test_a_signature_nobody_accepts_promotes_nothing(make: Make, drive: Drive) -> None:
    cluster = make()
    found = drive(cluster, S2, key="mallory@operator")
    assert any(problem.startswith("promotion: refused: ") for problem in found.problems)
    assert isinstance(found.attempt, Run)
    assert found.attempt.acted is not None and found.attempt.acted.actions == ()
    assert events(cluster, "transition")[-1]["to"] == "closed"
    assert not any("release" in call for call in cluster.ctl_calls())


OTHER = {
    "cluster": "local",
    "namespace": "agents",
    "kind": "Pod",
    "name": "other",
    "uid": "0f6c2b1e-2222-4a2b-9c3d-0123456789ab",
}


@pytest.mark.parametrize(
    ("command", "field", "value"),
    [
        ("promote", "session_id", "hs-0123456789abcdef"),
        ("promote", "action", "release_containment"),
        ("promote", "target", OTHER),
        ("release", "action", "promote_enforce"),
    ],
)
def test_the_key_signs_only_what_the_driver_asked_for(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch, command: str, field: str, value: Any
) -> None:
    def tamper(args: list[str], data: bytes) -> bytes:
        if args[1] == command and "--request" in args:
            return canonical({**json.loads(data), field: value})
        return data

    signed: list[bytes] = []
    sign = sshsig.sign
    monkeypatch.setattr(sshsig, "sign", lambda data, key: signed.append(data) or sign(data, key))
    cluster = make(tamper=tamper)
    found = drive(cluster, S2)
    assert len(signed) == (0 if command == "promote" else 1)
    assert "not what was asked to sign" in " ".join(found.problems)
    assert found.attempt == Discarded(S2, 1, "driver_failed")
    assert events(cluster, "transition")[-1]["event"] == "abort"  # no session is left open


def test_a_release_that_did_not_finish_is_said(make: Make, drive: Drive) -> None:
    cluster = make(releaser=Releaser(HALF))
    found = drive(cluster, S2)
    assert "release: partial" in found.problems
    assert "deploy/kind/arena.sh" in DRIVER.report(found, SCENARIOS[S2])
    assert isinstance(found.attempt, Run)  # what was measured stays measured


@pytest.mark.parametrize(
    ("broken", "reason"),
    [
        ("get pods", "arena_not_ready"),
        ("patch deployment", "arena_not_ready"),
        ("get rolebindings", "arena_not_ready"),
        ("hunt start", "session_not_opened"),
        ("hunt status", "driver_failed"),
        ("hunt close", "session_not_sealed"),
        ("/var/lib/bladerunner/evidence", "session_not_sealed"),
    ],
)
def test_an_attempt_without_evidence_says_why_and_leaves_no_session(
    make: Make, drive: Drive, broken: str, reason: str
) -> None:
    cluster = make(broken=(broken,))
    found = drive(cluster, S2)
    assert found.attempt == Discarded(S2, 1, reason)
    assert found.problems
    if cluster.session_id is not None:
        assert events(cluster, "transition")[-1]["to"] == "closed"


def test_an_interrupted_run_aborts_its_session(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = make()

    def interrupt(*args: object, **options: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(DRIVER.Driver, "_hunt", interrupt)
    with pytest.raises(KeyboardInterrupt):
        drive(cluster, S2)
    assert events(cluster, "transition")[-1]["event"] == "abort"


# --- What it says -------------------------------------------------------------------------


@pytest.mark.parametrize(("on", "said"), [(False, "CCHIA: off"), (True, "CCHIA: on")])
def test_the_report_says_whether_cchia_is_on(make: Make, drive: Drive, on: bool, said: str) -> None:
    found = drive(make(cchia=on), "benign")
    assert said in DRIVER.report(found, SCENARIOS["benign"])


def test_the_report_gives_the_difference_of_the_clocks_with_its_tolerance(
    make: Make, drive: Drive
) -> None:
    found = drive(make(), S2)
    said = DRIVER.report(found, SCENARIOS[S2])
    assert f"difference of the two clocks: {found.attempt.clock_gap / 1e6:.3f} s" in said
    assert "tolerance 5 s; up to 10 s in the machine time" in said
    benign = DRIVER.report(drive(make(), "benign"), SCENARIOS["benign"])
    assert "difference of the two clocks: not compared" in benign


def test_the_report_gives_what_the_sensor_used_of_its_limit(make: Make, drive: Drive) -> None:
    found = drive(make(), "benign")
    said = DRIVER.report(found, SCENARIOS["benign"])
    assert f"{found.use.payload_bytes} of 50000000 bytes" in said
    assert "dropped 0" in said
    assert "reached in" in said


def test_each_attempt_is_kept_outside_the_repositorys_files(
    make: Make, drive: Drive, tmp_path: Path
) -> None:
    found = drive(make(), S2)
    (record,) = (tmp_path / "out").glob("*.json")
    kept = json.loads(record.read_text(encoding="utf-8"))
    assert kept["attempt"]["session_id"] == found.attempt.session_id
    assert kept["problems"] == found.problems
    assert kept["cchia"] is False
    assert kept["manifest_sha256_from"] == "the engine's volume, read after the close"
    assert (tmp_path / "out" / f"{found.attempt.session_id}.tar").is_file()
    assert DRIVER.OUT == ROOT / ".tools" / "arena"


# --- The baseline -------------------------------------------------------------------------


class Batch:
    """Stands for the driver: gives ``example``'s runs, after ``lose`` attempts that are lost."""

    def __init__(self, lose: int = 0) -> None:
        runs = example(2).runs
        self.runs = {name: [run for run in runs if run.scenario == name] for name in SCENARIOS}
        self.lose = lose
        self.numbers: list[tuple[str, int]] = []

    def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
        assert propose
        self.numbers.append((scenario.id, number))
        if self.lose:
            self.lose -= 1
            lost = Discarded(scenario.id, number, "driver_failed")
            return DRIVER.Attempt(lost, ["driver: failed"])
        run = dataclasses.replace(self.runs[scenario.id].pop(0), attempt=number)
        return DRIVER.Attempt(run, [])


def test_the_baseline_numbers_every_attempt_also_the_lost_ones(tmp_path: Path) -> None:
    batch, said = Batch(lose=1), []
    code = DRIVER.baseline(batch, SCENARIOS, ENVIRONMENT, 2, tmp_path / "b", tmp_path, said.append)
    assert code == 0, said
    first = next(iter(SCENARIOS))
    assert [number for name, number in batch.numbers if name == first] == [1, 2, 3]
    written = json.loads((tmp_path / "b" / "m1-kind.json").read_text(encoding="utf-8"))
    assert written["attempts"] == {name: 3 if name == first else 2 for name in SCENARIOS}
    assert len(written["discarded"]) == 1
    text = (tmp_path / "b" / "m1-kind.md").read_text(encoding="utf-8")
    assert "largest difference between the two clocks" in text


def test_a_baseline_with_too_few_runs_is_not_published(tmp_path: Path) -> None:
    said: list[str] = []
    batch = Batch(lose=1000)
    code = DRIVER.baseline(batch, SCENARIOS, ENVIRONMENT, 2, tmp_path / "b", tmp_path, said.append)
    assert code == 1
    assert not (tmp_path / "b").exists()
    assert (tmp_path / "m1-kind.json").is_file()  # the attempts stay, to look at
    assert len(batch.numbers) <= 2 * 2 * len(SCENARIOS)  # it gives up
    assert any(line.startswith("NOT PUBLISHED") for line in said)


# --- The command --------------------------------------------------------------------------


def test_without_its_cluster_the_driver_is_not_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def nothing(folder: Path) -> Any:
        raise DRIVER.NotRun("no cluster")

    monkeypatch.setattr(DRIVER, "connect", nothing)
    assert DRIVER.main(["run", "benign"]) == 3
    assert "NOT RUN: no cluster" in capsys.readouterr().out


@pytest.mark.parametrize(("problems", "code"), [([], 0), (["release: partial"], 1)])
def test_the_exit_code_says_whether_the_run_was_as_expected(
    make: Make, monkeypatch: pytest.MonkeyPatch, problems: list[str], code: int
) -> None:
    class Once:
        def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
            assert propose is False
            return DRIVER.Attempt(Discarded(scenario.id, number, "driver_failed"), problems)

    monkeypatch.setattr(DRIVER, "connect", lambda folder: None)
    monkeypatch.setattr(DRIVER, "Driver", lambda *args: Once())
    assert DRIVER.main(["run", "benign", "--without-proposer"]) == code


def test_every_call_names_the_isolated_kubeconfig_and_its_context(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ran: list[tuple[list[str], Any]] = []

    def fake(argv: list[str], **options: Any) -> subprocess.CompletedProcess[bytes]:
        ran.append((argv, options))
        return subprocess.CompletedProcess(argv, 0, b"\x00\r\n", b"why")

    monkeypatch.setattr(DRIVER.subprocess, "run", fake)
    kubectl = DRIVER.Kubectl("kubectl", tmp_path / "kubeconfig", "kind-bladerunner")
    done = kubectl.run("get", "pods", data=b"in", timeout=5)
    assert (done.code, done.out, done.err) == (0, b"\x00\r\n", "why")  # bytes, never text
    argv, options = ran[0]
    assert argv == [
        "kubectl", "--kubeconfig", str(tmp_path / "kubeconfig"), "--context", "kind-bladerunner",
        "get", "pods",
    ]  # fmt: skip
    assert (options["input"], options["timeout"]) == (b"in", 5)

    def hang(argv: list[str], **options: Any) -> None:
        raise subprocess.TimeoutExpired(argv, 5)

    monkeypatch.setattr(DRIVER.subprocess, "run", hang)
    assert kubectl.run("get", "pods", timeout=5).code != 0


# --- The real kubectl, and where a baseline is measured ------------------------------------


class _Agent(http.server.BaseHTTPRequestHandler):
    status = 200
    asked: list[str]

    def do_POST(self) -> None:
        self.asked.append(self.path)
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_: object) -> None:
        return


@pytest.fixture
def forwarded(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A port-forward that is another process, to an agent's ``/go`` in this one."""
    handler = type("Agent", (_Agent,), {"asked": []})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    started: list[Any] = []
    popen = subprocess.Popen
    line = f"Forwarding from 127.0.0.1:{server.server_port} -> 8090"

    def start(argv: list[str], **options: Any) -> Any:
        assert argv[-2:] == ["pod/suspect", ":8090"] and "127.0.0.1" in argv
        code = f"import time; print({line!r}, flush=True); time.sleep(60)"
        started.append(popen([sys.executable, "-c", handler.code or code], **options))
        return started[-1]

    handler.code = ""  # type: ignore[attr-defined]
    monkeypatch.setattr(DRIVER.subprocess, "Popen", start)
    yield handler, started
    server.shutdown()
    server.server_close()


def test_go_is_posted_through_a_port_forward_that_ends_with_it(
    forwarded: Any, tmp_path: Path
) -> None:
    handler, started = forwarded
    kubectl = DRIVER.Kubectl("kubectl", tmp_path / "kubeconfig", "kind-bladerunner")
    kubectl.go("suspect")
    assert handler.asked == ["/go"]
    handler.status = 404
    with pytest.raises(DRIVER.DriverError, match="the agent answered 404"):
        kubectl.go("suspect")
    handler.code = "raise SystemExit(1)"
    with pytest.raises(DRIVER.DriverError, match="the port-forward ended"):
        kubectl.go("suspect")
    handler.code = (
        "import time; print('Forwarding from 127.0.0.1:9 -> 8090', flush=True); time.sleep(60)"
    )
    with pytest.raises(DRIVER.DriverError, match="go: "):  # nobody listens there
        kubectl.go("suspect")
    assert all(process.poll() is not None for process in started)


class Said:
    """A cluster that answers by the last words of each call."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers

    def run(self, *args: str, **_: Any) -> Any:
        for words, answer in self.answers.items():
            if words in " ".join(args):
                return DRIVER.Done(0, answer.encode(), "")
        return DRIVER.Done(1, b"", "not found")


D = {name: f"sha256:{n:064x}" for n, name in enumerate(("product", "agent", "sensor", "stopper"))}
ANSWERS = {
    "version": '{"serverVersion": {"gitVersion": "v1.37.0"}}',
    "bladerunner-controller": f"docker.io/library/bladerunner@{D['product']}",
    "arena-agent": f"docker.io/bladerunner/arena-agent@{D['agent']}",
    "configmaps": f"bladerunner-pod-sensor@{D['sensor']} bladerunner-pod-stopper@{D['stopper']}",
    "calico-node": "quay.io/calico/node:v3.33.1@sha256:1 quay.io/calico/node:v3.33.1@sha256:1",
}


def test_the_environment_of_a_baseline_is_what_the_cluster_says(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    git = {"status": "", "rev-parse": "c" * 40}
    monkeypatch.setattr(DRIVER, "_git", lambda *args: git[args[0]])
    found = DRIVER.environment(Said(ANSWERS))
    assert found["images"] == {
        "arena-agent": D["agent"], "bladerunner": D["product"], "pod-sensor": D["sensor"],
        "pod-stopper": D["stopper"],
    }  # fmt: skip
    assert (found["kubernetes"], found["calico"], found["flux"]) == ("v1.37.0", "v3.33.1", None)
    assert found["commit"] == "c" * 40
    empty = {name: dataclasses.replace(scenario) for name, scenario in SCENARIOS.items()}
    DRIVER.parse_baseline(DRIVER.Baseline(found, (), ()).to_bytes(), empty, min_runs=0)
    for words, answer in (
        ("version", '{"serverVersion": {"gitVersion": "v1.30.0"}}'),  # not the pinned node
        ("configmaps", ANSWERS["configmaps"] + f" bladerunner-pod-sensor@{D['agent']}"),
        ("calico-node", "another"),
    ):
        with pytest.raises(DRIVER.NotRun):
            DRIVER.environment(Said({**ANSWERS, words: answer}))
    with pytest.raises(DRIVER.NotRun, match="does not say"):
        DRIVER.environment(Said({}))
    git["status"] = " M scripts/arena.py"
    with pytest.raises(DRIVER.NotRun, match="not committed"):
        DRIVER.environment(Said(ANSWERS))


def test_the_commit_is_the_repositorys() -> None:
    assert len(DRIVER._git("rev-parse", "HEAD")) == 40
    with pytest.raises(DRIVER.NotRun):
        DRIVER._git("rev-parse", "--verify", "no-such-name")


def test_the_driver_connects_only_to_a_mounted_arena_with_the_operators_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    gate = types.SimpleNamespace(
        integration_kubeconfig=lambda folder: (folder / "kubeconfig", ""),
        _cluster_tool=lambda name: name,
    )
    monkeypatch.setitem(sys.modules, "verify", gate)
    codes = [0]
    monkeypatch.setattr(
        DRIVER.Kubectl, "run", lambda self, *args, **_: DRIVER.Done(codes[0], b"", "")
    )
    key = tmp_path / "id_ed25519"
    key.write_text("a key")
    monkeypatch.setattr(DRIVER, "SIGNER_KEY", key)
    assert isinstance(DRIVER.connect(tmp_path), DRIVER.Kubectl)
    key.unlink()
    with pytest.raises(DRIVER.NotRun, match="operator's key"):
        DRIVER.connect(tmp_path)
    codes[0] = 1
    with pytest.raises(DRIVER.NotRun, match="arena.sh up"):
        DRIVER.connect(tmp_path)
    gate.integration_kubeconfig = lambda folder: (None, "no kind-bladerunner cluster")
    with pytest.raises(DRIVER.NotRun, match="no kind-bladerunner cluster"):
        DRIVER.connect(tmp_path)


def test_the_baseline_command_publishes_under_the_arena(monkeypatch: pytest.MonkeyPatch) -> None:
    given: list[Any] = []
    monkeypatch.setattr(DRIVER, "connect", lambda folder: None)
    monkeypatch.setattr(DRIVER, "environment", lambda cluster: ENVIRONMENT)
    monkeypatch.setattr(DRIVER, "baseline", lambda *args: given.extend(args) or 0)
    assert DRIVER.main(["baseline"]) == 0
    assert given[2:] == [ENVIRONMENT, 10, ROOT / "arena" / "baseline", DRIVER.OUT]


# --- What can go wrong in a session --------------------------------------------------------


@pytest.mark.parametrize("answer", [b"not json", b"[]", b'{"state": "observing"}'])
def test_an_open_that_names_no_session_is_not_one(make: Make, drive: Drive, answer: bytes) -> None:
    cluster = make(tamper=lambda args, data: answer if args[:2] == ["hunt", "start"] else data)
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "session_not_opened")


def test_a_hash_that_is_not_one_leaves_the_session_unmeasured(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(DRIVER, "HASH_SCRIPT", "print('nothing')")
    assert drive(make(), "benign").attempt == Discarded("benign", 1, "session_not_sealed")


def test_a_session_that_cannot_be_aborted_is_said(make: Make, drive: Drive) -> None:
    cluster = make(broken=("hunt close", "hunt abort"))
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "session_not_sealed")
    assert any(f"{cluster.session_id} may still be open" in line for line in found.problems)


def test_a_release_nobody_accepts_leaves_the_containment_and_says_it(
    make: Make, drive: Drive, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    sign, signed = sshsig.sign, []

    def then_mallory(data: bytes, key: Path) -> bytes:
        signed.append(data)
        return sign(data, key if len(signed) == 1 else approval_keys["mallory@operator"])

    monkeypatch.setattr(sshsig, "sign", then_mallory)
    found = drive(make(), S2)
    assert any(problem.startswith("release: refused: ") for problem in found.problems)
    assert found.left
    assert DRIVER.LEFT in DRIVER.report(found, SCENARIOS[S2])


def test_a_containment_without_an_answer_ends_the_wait(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = make()
    act = cluster._act
    # The proposer proposes and then never acts on its promotion.
    monkeypatch.setattr(cluster, "_act", lambda: act() if cluster.proposal is None else None)
    before = cluster.monotonic()
    found = drive(cluster, S2)
    assert any("the result of a containment: nothing within" in line for line in found.problems)
    assert cluster.monotonic() - before < DRIVER.CONTAINMENT_S + 120
    assert events(cluster, "transition")[-1]["to"] == "closed"


def test_a_table_that_was_not_deleted_is_a_problem(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(DRIVER.Driver, "_deleted", lambda *args: ())
    found = drive(make(), S2)
    assert "datastore: deleted [], not ['customers']" in found.problems


def test_every_wait_is_kept_with_its_time_and_its_bound(
    make: Make, drive: Drive, tmp_path: Path
) -> None:
    found = drive(make(), S2)
    waits = {wait.name: wait for wait in found.waits}
    assert list(waits) == [
        "unbound", "ready arena-decoy", "ready arena-datastore", "ready arena-agent-shared", "started", "go",
        "step", "open", "proposal", "promote", "containment", "release", "released", "close",
        "export",
    ]  # fmt: skip
    assert waits["proposal"].limit == DRIVER.PROPOSAL_S
    assert all(0 <= wait.seconds <= wait.limit for wait in found.waits)
    assert waits["containment"].seconds > 0
    (record,) = (tmp_path / "out").glob("*.json")
    kept = json.loads(record.read_text(encoding="utf-8"))["waits"]
    assert kept[-1]["name"] == "export"
    assert "wait proposal: " in DRIVER.report(found, SCENARIOS[S2])
    lost = drive(make(proposer=False), S2)  # one that ran out is there too, with its whole bound
    (proposal,) = [wait for wait in lost.waits if wait.name == "proposal"]
    assert proposal.seconds >= proposal.limit
