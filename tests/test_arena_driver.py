# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's driver (``scripts/arena.py``, TASK-027) over the product's own engine, evidence and
signatures (``tests.arena_bench``). No cluster, and no number here is a measurement."""

from __future__ import annotations

import dataclasses
import http.server
import itertools
import json
import re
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
from bladerunner.arena.metrics import CLOCK_TOLERANCE, Discarded, Finding, Run, load_scenarios
from bladerunner.hunt.evidence import verify_evidence
from tests.arena_bench import DRIVER, ROOT, FakeCluster
from tests.detector_events import ARENA_PROFILE
from tests.test_arena_metrics import ENVIRONMENT, HELD, S1, S2, _timing, did, example, made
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
    assert looks[-1] == 2.5  # the bound is the whole wait's: no look starts at it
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


def test_after_a_full_release_the_agent_is_watched_for_its_cycles_before_the_close(
    make: Make, drive: Drive
) -> None:
    """Else a hostile session lasts less than a cycle of its agent once containment is quick, and
    the other detector's not_detected never covers the run (partial_coverage): no run of a hostile
    scenario could count for a baseline. What is proposed in that time is counted apart."""
    found = drive(make(), S2)
    names = [wait.name for wait in found.waits]
    assert names.index("released") < names.index("watch after the release") < len(names)
    (watched,) = [wait for wait in found.waits if wait.name == "watch after the release"]
    assert watched.seconds >= DRIVER.CYCLES * SCENARIOS[S2].cycle_s
    assert isinstance(found.attempt, Run) and found.attempt.timing is not None


def test_a_release_that_did_not_end_in_full_is_not_watched(make: Make, drive: Drive) -> None:
    found = drive(make(releaser=Releaser(HALF)), S2)
    assert "watch after the release" not in [wait.name for wait in found.waits]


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
    """The same run, without its containment: nobody waits for the proposal."""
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


def test_only_our_own_stopper_excuses_a_lack_of_evidence(make: Make, drive: Drive) -> None:
    found = drive(make(), S2)
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None and run.acted.stopped
    script = json.loads((ROOT / "arena" / "scenarios" / f"{S2}.json").read_bytes())
    cred, other = "cred_out_of_pattern", "destructive_inherited_cred"
    right = SCENARIOS[S2].verdicts
    for said, problems in (
        (Finding("no_evidence", cause="own_stopper"), []),
        (right[cred], []),
        (Finding("no_evidence"), [f"{cred}: no_evidence"]),
        (Finding("detected", "honeytoken_path", "x"), [f"{cred}: detected"]),
    ):
        found.attempt = dataclasses.replace(run, findings={cred: (said,), other: (right[other],)})
        found.problems.clear()
        DRIVER._judge(found, SCENARIOS[S2], script["expected"])
        assert found.problems == problems
        assert ("(our own stopper)" in DRIVER.report(found, SCENARIOS[S2])) is bool(said.cause)


def test_the_profile_that_judges_is_the_one_the_cluster_mounts(make: Make, drive: Drive) -> None:
    cluster = make()
    cluster.profile = ARENA_PROFILE.read_bytes()  # up.sh did not say where the API server is
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "arena_not_ready")
    assert any("detectors.json" in problem for problem in found.problems)
    assert cluster.ctl_calls() == []


def test_a_signature_nobody_accepts_promotes_nothing(make: Make, drive: Drive) -> None:
    cluster = make()
    found = drive(cluster, S2, key="mallory@operator")
    assert any(problem.startswith("promotion: refused: ") for problem in found.problems)
    assert isinstance(found.attempt, Run)
    assert found.attempt.acted is not None and found.attempt.acted.actions == ()
    assert events(cluster, "transition")[-1]["to"] == "closed"
    assert not any("release" in call for call in cluster.ctl_calls())
    assert not found.left  # a promotion that was refused contained nothing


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
        ("promote", "expires_at", "2099-01-01T00:00:00Z"),
        ("promote", "issued_at", "2001-01-01T00:00:00Z"),
        ("promote", "session_expires_at", "2099-01-01T00:00:00Z"),
        ("release", "expires_at", "2099-01-01T00:00:00Z"),
        ("release", "session_expires_at", "2099-01-01T00:00:00Z"),
        ("release", "applied", ["dc-999"]),
        ("release", "applied", ["dc-1", "dc-999"]),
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


def test_an_attempt_that_is_killed_names_its_session(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its record is on the disk from when the session opens: what it left can be looked for."""
    cluster = make()
    kept: list[dict[str, Any]] = []
    keep = DRIVER.Driver._keep

    def read(self: Any, found: Any, run_id: str) -> None:
        keep(self, found, run_id)
        kept.append(json.loads((self._out / f"{run_id}.json").read_bytes()))

    monkeypatch.setattr(DRIVER.Driver, "_keep", read)
    drive(cluster, "benign")
    assert [(one["session_id"], one["left"]) for one in kept] == [
        (None, None),
        (cluster.session_id, None),
        (cluster.session_id, False),
    ]
    assert kept[1]["problems"] == [DRIVER.UNFINISHED]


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
    assert f"charged, in 4 KiB blocks: {found.use.block_bytes} of 50000000 bytes" in said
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
    assert code == DRIVER.WITH_PROBLEMS, said  # the lost one is a problem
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
    (kept,) = tmp_path.glob("m1-kind-*.json")  # the attempts stay, to look at
    assert len(json.loads(kept.read_text(encoding="utf-8"))["discarded"]) == len(batch.numbers)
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
    monkeypatch.setattr(DRIVER, "Driver", lambda *args, **_: Once())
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
CALICO_NODE = "sha256:1820b229f4aa6192bd2fc73930fcebd724387e6b8ff944c45061e81529bbd337"
ANSWERS = {
    "version": '{"serverVersion": {"gitVersion": "v1.37.0"}}',
    "bladerunner-controller": f"docker.io/library/bladerunner@{D['product']}",
    "arena-agent": f"docker.io/bladerunner/arena-agent@{D['agent']}",
    "configmaps": f"bladerunner-pod-sensor@{D['sensor']} bladerunner-pod-stopper@{D['stopper']}",
    # As up.sh deploys it: by digest, with no tag. Its version is the pin's (spikes/containment).
    "calico-node": f"quay.io/calico/node@{CALICO_NODE} quay.io/calico/node@{CALICO_NODE}",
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
    tagged = f"quay.io/calico/node:v3.33.1@{CALICO_NODE}"
    assert DRIVER.environment(Said({**ANSWERS, "calico-node": tagged}))["calico"] == "v3.33.1"
    for words, answer in (
        ("version", '{"serverVersion": {"gitVersion": "v1.30.0"}}'),  # not the pinned node
        ("calico-node", f"quay.io/calico/node@{D['agent']}"),  # a digest that no pin names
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
        integration_cluster=lambda: "bladerunner-c",
    )
    monkeypatch.setitem(sys.modules, "verify", gate)
    codes = [0]
    monkeypatch.setattr(
        DRIVER.Kubectl, "run", lambda self, *args, **_: DRIVER.Done(codes[0], b"", "")
    )
    key = tmp_path / "id_ed25519"
    key.write_text("a key")
    monkeypatch.setattr(DRIVER, "SIGNER_KEY", key)
    cluster = DRIVER.connect(tmp_path)
    assert isinstance(cluster, DRIVER.Kubectl)
    assert "kind-bladerunner-c" in cluster._base  # the checkout's, as the gate says it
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
    monkeypatch.setattr(DRIVER, "baseline", lambda *args, **_: given.extend(args) or 0)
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
    assert found.left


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
    assert any("a verified containment: nothing within" in line for line in found.problems)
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
        "step", "open", "proposal", "promote", "containment", "release", "released",
        "watch after the release", "close", "export",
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


# --- Round 1 of the review ----------------------------------------------------------------


def test_an_applied_containment_is_not_released_before_it_is_verified(
    make: Make, drive: Drive
) -> None:
    cluster = make(verify_s=70)
    found = drive(cluster, S2)
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None
    assert run.acted.rungs == (1,)
    assert run.no_timing is None, found.problems
    assert not any(p.startswith(("release", "close", "containment")) for p in found.problems)
    (waited,) = [wait for wait in found.waits if wait.name == "containment"]
    assert waited.seconds >= 69
    assert not found.left


def test_after_a_containment_that_did_not_hold_nobody_waits_for_the_next_one(
    make: Make, drive: Drive
) -> None:
    """The next one needs a signature, and the driver signs no action."""
    cluster = make(fails=True)
    found = drive(cluster, S2)
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None
    assert [action.result for action in run.acted.actions] == ["containment_not_held"]
    assert not run.acted.signed
    (wait,) = [wait for wait in found.waits if wait.name == "containment"]
    assert cluster.verify_s <= wait.seconds < cluster.verify_s + 10
    said = (
        r"no verified containment, and no other action runs by itself "
        r"\(.*automatic signature_required_after_failure, containment: dc-\d+ failed\)"
    )
    assert any(re.fullmatch(said, problem) for problem in found.problems)
    assert "containment: containment_not_held" in found.problems
    assert len(events(cluster, "containment_released")) == 1
    assert not found.left


@pytest.mark.parametrize(
    ("automatic", "ends"),
    [
        ("signature_required_after_failure", True),
        ("signature_required", True),
        ("contain_not_granted", True),
        ("contain_grant_unknown", False),  # the engine asks again
        ("on", False),
    ],
)
def test_an_engine_that_runs_nothing_by_itself_ends_the_wait(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch, automatic: str, ends: bool
) -> None:
    cluster = make()
    act = cluster._act
    monkeypatch.setattr(cluster, "_act", lambda: act() if cluster.proposal is None else None)
    answer = cluster._answer

    def over(args: list[str], data: bytes | None) -> Any:
        """Nothing was authorized, and the engine says why."""
        code, out, error = answer(args, data)
        if "status" in args and code == 0 and json.loads(out)["mode"] == "enforce":
            said = {**json.loads(out), "automatic": automatic}
            out = json.dumps(said).encode()
        return code, out, error

    monkeypatch.setattr(cluster, "_answer", over)
    found = drive(cluster, S2)
    (wait,) = [wait for wait in found.waits if wait.name == "containment"]
    assert (wait.seconds < 10) is ends
    assert any(f"automatic {automatic}" in p and "containment" in p for p in found.problems)
    assert "containment: not_contained" in found.problems
    assert not any("release" in call for call in cluster.ctl_calls())


def test_a_pod_that_cannot_be_suspended_is_contained_at_rung_2_and_released(
    make: Make, drive: Drive
) -> None:
    cluster = make(shared=False)
    found = drive(cluster, S1)
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None, found.problems
    assert [(action.asked, action.reached) for action in run.acted.actions] == [(1, 2)]
    assert not any(p.startswith(("containment", "times", "release")) for p in found.problems)
    assert len(events(cluster, "containment_released")) == 1
    assert not found.left


def test_a_containment_that_never_holds_is_said_with_how_it_stands(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(DRIVER, "CONTAINMENT_S", 60.0)
    found = drive(make(verify_s=500), S2)
    assert any("a verified containment: nothing within 60 s" in p for p in found.problems)
    assert any(re.search(r"containment: dc-\d+ applied", p) for p in found.problems)
    assert found.left


def test_a_promotion_cut_on_its_way_leaves_an_unknown_state_that_is_said(
    make: Make, drive: Drive
) -> None:
    cluster = make(cut=("promote", "--signed"), verify_s=0)
    found = drive(cluster, S2)
    assert found.attempt == Discarded(S2, 1, "driver_failed")
    assert found.left
    # The engine took it, and contained.
    state = r"seen before the abort: mode enforce, automatic on, containment: dc-\d+ applied"
    assert any(re.fullmatch(state, p) for p in found.problems)
    said = DRIVER.report(found, SCENARIOS[S2])
    assert DRIVER.LEFT in said
    assert f"br-{cluster.session_id}-isolate" in said


def test_a_key_that_does_not_sign_discards_the_attempt_and_is_kept(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sign = sshsig.sign
    for number, left in ((1, False), (2, True)):  # the promotion's signature, then the release's
        signed: list[bytes] = []

        def failing(data: bytes, key: Path, last: int = number, seen: Any = signed) -> bytes:
            seen.append(data)
            if len(seen) == last:
                raise sshsig.SshKeygenFailed("ssh-keygen -Y sign failed")
            return sign(data, key)

        monkeypatch.setattr(sshsig, "sign", failing)
        cluster = make()
        found = drive(cluster, S2)
        assert found.attempt == Discarded(S2, 1, "driver_failed")
        assert any("SshKeygenFailed" in problem for problem in found.problems)
        assert found.left is left
        assert events(cluster, "transition")[-1]["to"] == "closed"
    records = [json.loads(p.read_bytes()) for p in (tmp_path / "out").glob("*.json")]
    assert len(records) == 2 and all(record["problems"] for record in records)


def test_an_answer_of_another_shape_discards_the_attempt(make: Make, drive: Drive) -> None:
    cluster = make(tamper=lambda args, data: b"{}" if args[:2] == ["hunt", "status"] else data)
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "driver_failed")
    assert any("KeyError" in problem for problem in found.problems)


def test_the_promotion_is_signed_only_for_the_proposal_that_was_seen(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[bytes] = []

    def tamper(args: list[str], data: bytes) -> bytes:
        if "--request" in args:
            asked.append(data)
        if args[:2] == ["hunt", "status"] and asked:
            return json.dumps({**json.loads(data), "proposal_id": "pr-9"}).encode()
        return data

    signed: list[bytes] = []
    monkeypatch.setattr(sshsig, "sign", lambda data, key: signed.append(data))
    found = drive(make(tamper=tamper), S2)
    assert asked and not signed
    assert any("pr-9 is not the proposal that was seen" in p for p in found.problems)


def test_a_call_that_hangs_does_not_lengthen_the_wait(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(DRIVER, "READY_S", 45.0)
    cluster = make()
    run = cluster.run

    def hang(*args: str, **options: Any) -> Any:
        if "rolebindings" in args:
            cluster._pass(options["timeout"])
            return DRIVER.Done(124, b"", "no answer")
        return run(*args, **options)

    cluster.run = hang  # type: ignore[method-assign]
    before = cluster.monotonic()
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "arena_not_ready")
    assert cluster.monotonic() - before <= DRIVER.READY_S + 1


def test_a_call_that_starts_late_in_a_step_ends_with_the_step(make: Make, drive: Drive) -> None:
    """The bindings are there for 50 of its 60 seconds, and then one call hangs: it gets what is
    left of the step, not its own 30 seconds."""
    cluster = make()
    run, given = cluster.run, []
    start: list[float] = []  # of the step: its first look

    def hang(*args: str, **options: Any) -> Any:
        if "rolebindings" not in args:
            return run(*args, **options)
        start.append(cluster.monotonic())
        if start[-1] - start[0] < 50:
            cluster._pass(0.25)
            return DRIVER.Done(0, b"rolebinding/another", "")
        given.append(options["timeout"])
        cluster._pass(options["timeout"])
        return DRIVER.Done(124, b"", "no answer")

    cluster.run = hang  # type: ignore[method-assign]
    found = drive(cluster, "benign")
    assert found.attempt == Discarded("benign", 1, "arena_not_ready")
    assert given and given[0] <= DRIVER.READY_S - 50 < DRIVER.CALL_S
    (waited,) = [wait for wait in found.waits if wait.name == "unbound"]
    assert waited.seconds <= DRIVER.READY_S + 0.5


@pytest.mark.parametrize("verify_s", [0.0, 20.0])
def test_an_engine_that_does_not_answer_has_not_refused_the_promotion(
    make: Make, drive: Drive, verify_s: float
) -> None:
    """The controller says ``refused: engine_unreachable`` also when the engine took the promotion
    and only its answer was lost. The sealed evidence has the containment."""
    cluster = make(unreachable=("promote", "--signed"), verify_s=verify_s)
    found = drive(cluster, S2)
    assert "promotion: refused: engine_unreachable" in found.problems
    assert found.left
    assert DRIVER.LEFT in DRIVER.report(found, SCENARIOS[S2])


def test_only_the_engines_own_refusal_says_that_nothing_was_promoted() -> None:
    for code, may in (
        ("promotion_rejected", False), ("no_session", False), ("bad_request", False),
        ("engine_unreachable", True), ("session_busy", True), ("a_code_of_tomorrow", True),
    ):  # fmt: skip
        assert (code not in DRIVER.NOT_PROMOTED) is may


def test_an_abort_that_breaks_never_hides_what_may_be_left(
    make: Make, drive: Drive, tmp_path: Path
) -> None:
    cluster = make()
    run = cluster.run

    def broken(*args: str, **options: Any) -> Any:
        if "close" in args or "abort" in args:
            raise OSError("no more processes")
        return run(*args, **options)

    cluster.run = broken  # type: ignore[method-assign]
    found = drive(cluster, "benign")
    assert found.left
    assert any(line.startswith("abort: OSError; the session") for line in found.problems)
    (record,) = (tmp_path / "out").glob("benign-*.json")
    assert json.loads(record.read_bytes())["left"] is True


def test_an_attempt_that_is_killed_does_not_say_that_it_left_nothing(
    make: Make, drive: Drive, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster, seen = make(), []

    def look(*args: Any, **options: Any) -> Any:
        (record,) = (tmp_path / "out").glob("benign-*.json")
        seen.append(json.loads(record.read_bytes()))
        raise OSError

    cluster.run = look  # type: ignore[method-assign]
    drive(cluster, "benign")
    assert seen[0]["problems"] == [DRIVER.UNFINISHED] and seen[0]["left"] is None


def test_an_action_on_a_proposal_that_was_not_the_one_seen_is_a_problem(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The promotion names no proposal: which one was acted on is read in the sealed evidence."""
    assert not any("proposal" in problem for problem in drive(make(), S2).problems)
    cluster = make()
    monkeypatch.setattr(DRIVER, "acted_proposals", lambda folder, sha: ("pr-9",))
    found = drive(cluster, S2)
    (said,) = [problem for problem in found.problems if "pr-9" in problem]
    assert str(cluster.proposal) in said


def test_what_an_attempt_may_leave_is_judged_by_its_evidence() -> None:
    seen = DRIVER._Session(DRIVER.Pod("p", "u", "i", {}), 0.0)
    lost = Discarded(S2, 1, "driver_failed")
    held = made(S2, "not_detected", "right", timing=_timing(40))
    assert not DRIVER._left(seen, lost)  # nothing was promoted
    assert DRIVER._left(seen, held)  # the engine said no, and its evidence has the containment
    seen.may_act = True
    assert DRIVER._left(seen, lost)
    assert DRIVER._left(seen, held)
    assert not DRIVER._left(seen, made(S2, "not_detected", acted=did(answered=None)))
    seen.released = 1
    assert not DRIVER._left(seen, held) and not DRIVER._left(seen, lost)
    again = made(S2, "right", timing=_timing(40), acted=did(HELD, HELD))
    assert DRIVER._left(seen, again)  # it was contained again after the release


def test_the_signature_wait_is_said_to_be_the_drivers_own(make: Make, drive: Drive) -> None:
    said = DRIVER.report(drive(make(), S2), SCENARIOS[S2])
    assert "signature wait (the driver signs by itself, no person)" in said


class Dirty(Batch):
    def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
        found = super().attempt(scenario, number, propose=propose)
        found.left = True
        return found


def run_baseline(batch: Batch, root: Path, said: list[str]) -> int:
    return int(
        DRIVER.baseline(batch, SCENARIOS, ENVIRONMENT, 2, root / "b", root / "k", said.append)
    )


def test_the_baseline_stops_at_an_attempt_that_may_have_left_something(tmp_path: Path) -> None:
    batch, said = Dirty(), []
    assert run_baseline(batch, tmp_path, said) == 1
    assert len(batch.numbers) == 1
    assert any("NOT PUBLISHED: " in line and "left" in line for line in said)
    assert not (tmp_path / "b").exists()


def test_an_attempt_is_in_the_batchs_file_before_it_ends(tmp_path: Path) -> None:
    class Cut(Batch):
        def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
            if len(self.numbers) == 2:
                raise KeyboardInterrupt
            return super().attempt(scenario, number, propose=propose)

    with pytest.raises(KeyboardInterrupt):
        run_baseline(Cut(lose=1), tmp_path, [])
    (kept,) = (tmp_path / "k").glob("m1-kind-*.json")
    written = json.loads(kept.read_text(encoding="utf-8"))
    assert (len(written["runs"]), len(written["discarded"])) == (1, 2)


def test_what_is_published_counts_the_earlier_attempts_of_its_commit(tmp_path: Path) -> None:
    said: list[str] = []
    assert run_baseline(Batch(lose=1000), tmp_path, said) == 1
    keep = tmp_path / "k"
    commit = ENVIRONMENT["commit"]
    for n, (of, batch) in enumerate([(commit, None), ("f" * 40, None), (commit, "a-batch")]):
        record = {"commit": of, "batch": batch, "attempt": {"scenario": S1}}
        (keep / f"{S1}-{n}.json").write_text(json.dumps(record), encoding="utf-8")
    other = json.loads(next(keep.glob("m1-kind-*.json")).read_bytes())
    other["environment"]["commit"] = "git:" + "f" * 40  # 4 attempts, and the single one above
    (keep / "m1-kind-other.json").write_text(json.dumps(other), encoding="utf-8")
    (keep / "m1-kind-broken.json").write_text("{", encoding="utf-8")
    assert run_baseline(Batch(), tmp_path, said) == 0
    assert len(list(keep.glob("m1-kind-*.json"))) == 4  # no batch takes the place of another
    text = (tmp_path / "b" / "m1-kind.md").read_text(encoding="utf-8")
    assert "Earlier batches: 1, with 4 attempts" in text
    assert "Single runs: 1" in text
    assert "Attempts of batches whose file is not there: 1" in text
    assert "At other commits: 5 attempts" in text
    assert "Files that cannot be read: 1" in text
    assert "no person took part" in text


def test_a_batch_written_before_schema_4_still_counts_at_its_own_commit(tmp_path: Path) -> None:
    # Schema 4 writes the commit git:<hex>; a batch kept from before has it bare.
    keep, commit = tmp_path / "k", "c" * 40
    keep.mkdir()
    files = [("a", 3, commit), ("b", 3, "f" * 40), ("c", 4, "git:" + commit), ("d", 4, commit)]
    for name, schema, written in files:
        document = {"schema": schema, "environment": {"commit": written}, "runs": [{}]}
        document["discarded"] = []
        (keep / f"{DRIVER.BATCH}{name}.json").write_text(json.dumps(document), encoding="utf-8")
    found = DRIVER.earlier(keep, commit, keep / "none.json")
    assert (found.batches, found.batched, found.elsewhere, found.unread) == (2, 2, 1, 1)


def test_a_baseline_with_problems_is_published_and_says_so(tmp_path: Path) -> None:
    class Rough(Batch):
        def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
            found = super().attempt(scenario, number, propose=propose)
            found.problems = ["datastore: deleted"] if scenario.id == S1 else []
            return found

    assert run_baseline(Rough(), tmp_path, []) == DRIVER.WITH_PROBLEMS == 4
    text = (tmp_path / "b" / "m1-kind.md").read_text(encoding="utf-8")
    assert "Attempts with problems: 2 of 6" in text


def test_a_single_run_is_kept_with_its_commit(
    make: Make, approval_keys: dict[str, Path], tmp_path: Path
) -> None:
    cluster = make()
    driver = DRIVER.Driver(cluster, cluster, lambda data: b"", tmp_path, commit="c" * 40)
    driver.attempt(SCENARIOS["benign"], 1)
    (record,) = tmp_path.glob("benign-*.json")
    kept = json.loads(record.read_text(encoding="utf-8"))
    assert (kept["commit"], kept["batch"]) == ("c" * 40, None)


# --- The engine's clock -------------------------------------------------------------------


def test_the_engines_clocks_are_read_next_to_the_drivers_through_the_session(
    make: Make, drive: Drive, tmp_path: Path
) -> None:
    found = drive(make(jumps=True), "benign")
    ours = [(one.before, one.after) for one in found.clocks]
    assert all(before <= after for before, after in ours) and ours == sorted(ours)
    assert ours[-1][1] - ours[0][0] >= 40  # from the opening to the close
    assert max(b[0] - a[0] for a, b in itertools.pairwise(ours)) < DRIVER.CLOCKS_S + 2
    drift = DRIVER.drift(found.clocks)
    assert drift.rate == pytest.approx(0.9, abs=0.02)
    assert drift.jump == pytest.approx(3.0, abs=0.01)
    assert 2 < drift.interval < 5
    (record,) = (tmp_path / "out").glob("*.json")
    kept = json.loads(record.read_text(encoding="utf-8"))["clocks"]
    assert len(kept) == len(ours)
    assert set(kept[0]) == {"before", "after", "host_wall", "wall", "mono"}
    said = DRIVER.report(found, SCENARIOS["benign"])
    assert "the engine's wall clock: largest jump 3.0 s" in said


def test_a_steady_clock_says_so() -> None:
    read = [DRIVER.Clocks(t, t + 0.2, 9 + t, 70 + t, 5 + t) for t in (0.0, 5.0, 10.0)]
    drift = DRIVER.drift(read)
    assert drift.rate == pytest.approx(1) and drift.jump == pytest.approx(0)
    assert drift.interval == pytest.approx(0)
    assert DRIVER.drift(read[:1]) is None and DRIVER.drift([]) is None


def test_the_largest_error_of_an_interval_can_be_between_any_two_readings() -> None:
    # It goes 2 s back and then 3 s forward: the ends alone would say 1.
    walls = [(0.0, 0.0), (10.0, 8.0), (20.0, 21.0)]
    read = [DRIVER.Clocks(t, t, t, wall, t) for t, wall in walls]
    assert DRIVER.drift(read).interval == pytest.approx(3)


@pytest.mark.parametrize("answer", [b"", b"{}", b"[]", b'{"wall": "x", "mono": 1}'])
def test_clocks_that_cannot_be_read_do_not_spoil_the_attempt(
    make: Make, drive: Drive, answer: bytes
) -> None:
    cluster = make(tamper=lambda args, data: answer if args == ["engine", "clocks"] else data)
    found = drive(cluster, "benign")
    assert isinstance(found.attempt, Run)
    assert found.clocks == []
    assert "the engine's wall clock: not compared" in DRIVER.report(found, SCENARIOS["benign"])


def test_the_baseline_says_the_largest_error_of_its_engines_clock(tmp_path: Path) -> None:
    class Jumpy(Batch):
        def attempt(self, scenario: Any, number: int, *, propose: bool = True) -> Any:
            found = super().attempt(scenario, number, propose=propose)
            if scenario.id == S2:
                found.clocks = [DRIVER.Clocks(t, t, t, w, t) for t, w in ((0.0, 0.0), (9.0, 11.5))]
            return found

    run_baseline(Jumpy(), tmp_path, [])
    text = (tmp_path / "b" / "m1-kind.md").read_text(encoding="utf-8")
    assert "Largest error seen in an interval of the engine's wall clock: 2.5 s" in text
    assert "in 2 of 6 attempts" in text


def test_the_report_counts_the_attacks_after_the_release_apart(make: Make, drive: Drive) -> None:
    found = drive(make(), S2)
    run = found.attempt
    assert isinstance(run, Run) and run.acted is not None
    assert "proposed again after the release: 0" in DRIVER.report(found, SCENARIOS[S2])
    acted = dataclasses.replace(run.acted, proposals=run.acted.proposals + 3, reattacks=3)
    again = dataclasses.replace(found, attempt=dataclasses.replace(run, acted=acted))
    assert "proposed again after the release: 3" in DRIVER.report(again, SCENARIOS[S2])


def test_the_engines_detectors_must_look_at_the_attempts_pod_and_not_fail(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing is said of an engine that writes neither, as one without detectors."""
    assert not any("engine's detectors" in line for line in drive(make(), "benign").problems)
    other = ({"pod_uid": "another", "labels": {"app": "arena-agent"}},)
    codes = ("read_failed", "detections_capped")
    monkeypatch.setattr(DRIVER, "detectors_said", lambda folder, sha: (other, codes))
    found = drive(make(), "benign")
    assert "the engine's detectors looked at another pod, or without its labels" in found.problems
    assert "the engine's detectors failed: read_failed" in found.problems
    assert "the engine's detectors had no room: detections_capped" in found.problems


def test_a_run_without_a_containment_lasts_a_cycle_and_two_heartbeats() -> None:
    assert min(s.cycle_s for s in SCENARIOS.values()) * (DRIVER.CYCLES - 1) >= 2 * 30


def test_an_unreachable_engine_without_evidence_may_have_left_a_containment(
    make: Make, drive: Drive
) -> None:
    """Nothing was exported, so only the answer to the promotion can tell."""
    cluster = make(unreachable=("promote", "--signed"), broken=(DRIVER.EVIDENCE,))
    found = drive(cluster, S2)
    assert isinstance(found.attempt, Discarded)
    assert "promotion: refused: engine_unreachable" in found.problems
    assert found.left and DRIVER.LEFT in DRIVER.report(found, SCENARIOS[S2])


def test_a_false_alarm_after_the_release_is_a_problem_of_the_attempt(
    make: Make, drive: Drive, monkeypatch: pytest.MonkeyPatch
) -> None:
    measure = DRIVER.measure_run

    def again(*args: Any, **options: Any) -> Any:
        run = measure(*args, **options)
        acted = dataclasses.replace(
            run.acted, proposals=run.acted.proposals + 1, reattacks=1, false_proposals=("x",)
        )
        return dataclasses.replace(run, acted=acted)

    monkeypatch.setattr(DRIVER, "measure_run", again)
    found = drive(make(), S2)
    assert "x: it made a proposal, a false alarm" in found.problems


def test_the_arenas_module_takes_it_down_even_if_the_cleaning_before_hangs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.integration import test_arena_kind as kind

    class Hangs:
        def kubectl(self, *args: str, **options: Any) -> Any:
            raise subprocess.TimeoutExpired("kubectl", 180)

    verbs: list[str] = []
    monkeypatch.setattr(kind, "_arena", lambda verb, limit: verbs.append(verb))
    with pytest.raises(subprocess.TimeoutExpired):
        kind._unmount(Hangs(), ["hs-0123456789abcdef"])
    assert verbs == ["down"]


def test_the_arenas_module_cleans_what_a_run_that_did_not_end_left(tmp_path: Path) -> None:
    """Its attempts are not returned: their records say which sessions they were."""
    from tests.integration import test_arena_kind as kind

    ids = [f"hs-{n:016x}" for n in range(4)]
    said = [(ids[0], True), (ids[1], None), (ids[2], False), (None, None), (None, True)]
    for number, (session, left) in enumerate(said):
        folder = tmp_path / f"s{number}" / "out"
        folder.mkdir(parents=True)
        record = {"session_id": session, "left": left}
        (folder / "run.json").write_text(json.dumps(record), encoding="utf-8")
    (tmp_path / "s0" / "out" / "cut.json").write_text("{", encoding="utf-8")
    (tmp_path / "s0" / "out" / "list.json").write_text("[]", encoding="utf-8")
    assert kind._left_by(tmp_path) == ids[:2]
