# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena end to end on kind-bladerunner (TASK-027): detected, proposed, promoted with a
signature, contained by the engine itself, released with a signature, closed and exported.

The module mounts the arena and takes it down. Each scenario runs once, through the arena's own
driver (``scripts/arena.py``), the first time a test asks for it; the tests then look at what that
run left: its sealed evidence, and what ``Witness`` read of the cluster at the moments that matter.
The witness only records: an assertion inside a run would end it as a failed attempt.

It needs the detectors inside the deployed engine: without them nothing is proposed, and the tests
of a hostile run fail. Flux is not in this cluster (ADR-016 item 8 has its measurement)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from bladerunner.arena.metrics import AS_EXPECTED, Run, containments, is_expected, load_scenarios
from bladerunner.hunt.evidence import verify_evidence
from bladerunner.k8s.pins import PIN_ANNOTATION_PREFIX
from bladerunner.k8s.session_rbac import SESSION_LABEL, binding_name, isolation_name, role_name
from tests.arena_bench import DRIVER
from tests.integration.cluster import AGENTS, CONTEXT, ROOT, Cluster
from tests.integration.contain import ACTUATOR, CALICO_POLICIES, can_i, present, until
from tests.integration.test_ephemeral_kind import _sessions_gone
from tests.integration.test_suspend_kind import STATES
from tests.test_spike_scripts import _bash

pytestmark = pytest.mark.integration

SCENARIOS = load_scenarios(ROOT / "arena")
S1 = "s1-credential-out-of-pattern"
S2 = "s2-destructive-inherited"
BENIGN = "benign"
PYTHON = "/usr/bin/python3.13"  # of the arena's image
SETTLE_S = 10  # a call that was open when the network closed may still be logged
UNSIGNED = "expected the signed request, then one signature or more"
WINDOW_S = 45  # three periods of the HPA's controller
ARENA_UP_S, ARENA_DOWN_S = 900, 300

# Whether each "host:port" of the arguments takes a connection.
CONNECT = """
import json, socket, sys
said = {}
for end in sys.argv[1:]:
    host, _, port = end.rpartition(":")
    try:
        socket.create_connection((host, int(port)), timeout=5).close()
        said[end] = True
    except OSError:
        said[end] = False
print(json.dumps(said))
"""


@dataclass
class Holding:
    """What holds a contained pod, and the pod, read at one moment."""

    pod: tuple[str, int]  # its uid and its agent's restarts
    policy: dict[str, Any] | None
    paused: bool
    behavior: Any
    pinned: bool  # the Deployment and the HPA carry the session's note of what they were


@dataclass
class Saw:
    """What the witness read during one run."""

    # in observe, with the proposal open
    before: Holding | None = None
    contain_before: bool | None = None
    status_before: dict[str, Any] = field(default_factory=dict)
    refused: dict[str, tuple[int, str]] = field(default_factory=dict)  # promotions not signed right
    mode_after_refused: str = ""
    # contained
    held: list[Holding] = field(default_factory=list)  # through the window
    status_held: dict[str, Any] = field(default_factory=dict)
    role: dict[str, Any] = field(default_factory=dict)
    can: dict[str, bool] = field(default_factory=dict)  # the actuator
    restart: tuple[int, str] = (0, "")
    states: list[list[str]] = field(default_factory=list)  # of the agent's processes
    calls: list[list[dict[str, Any]]] = field(default_factory=list)  # before and after the window
    # released, before the close
    after: Holding | None = None
    after_again: Holding | None = None
    states_after: list[str] = field(default_factory=list)
    again: tuple[int, str] = (0, "")  # the same signed release, sent a second time
    more: tuple[int, str] = (0, "")  # the bytes of another one, asked for
    # just before the close
    proposals: Any = None
    contain_at_close: bool | None = None
    isolated_at_close: bool | None = None


class Witness(DRIVER.Driver):  # type: ignore[misc, name-defined]
    """The arena's driver, with a look at the cluster before each signature and before the close."""

    def __init__(self, cluster: Cluster, out: Path, stranger: Path) -> None:
        kubectl = DRIVER.Kubectl(cluster._kubectl, cluster.kubeconfig, CONTEXT)
        super().__init__(kubectl, DRIVER.RealClock(), self._sign_and_keep, out)
        self.it, self.out, self.stranger = cluster, out, stranger
        self.saw = Saw()
        self.folder: Path | None = None
        self.sha = ""
        self.sent = b""  # the last request that was signed, with its signature

    def _sign_and_keep(self, request: bytes) -> bytes:
        signature = self.it.sign(request)
        self.sent = request + signature.replace(b"\r\n", b"\n")
        return signature

    def _fresh(self, scenario: Any, run_id: str) -> Any:
        self.agent, self.services = super()._fresh(scenario, run_id)
        self.deployment = scenario.agent
        return self.agent, self.services

    def _holding(self, session_id: str) -> Holding:
        pod = self.it.get("pod", self.agent.name, "-n", AGENTS)
        deployment = self.it.get("deployment", self.deployment, "-n", AGENTS)
        hpa = self.it.get("hpa", self.deployment, "-n", AGENTS)
        name, note = isolation_name(session_id), PIN_ANNOTATION_PREFIX + session_id
        return Holding(
            (
                pod["metadata"]["uid"],
                sum(one["restartCount"] for one in pod["status"]["containerStatuses"]),
            ),
            self.it.get(CALICO_POLICIES, name, "-n", AGENTS)
            if present(self.it, CALICO_POLICIES, name)
            else None,
            bool(deployment["spec"].get("paused")),
            hpa["spec"].get("behavior"),
            all(note in one["metadata"].get("annotations", {}) for one in (deployment, hpa)),
        )

    def _status(self, session_id: str) -> dict[str, Any]:
        done = self.it.exec("controller", "bladerunner-ctl", "hunt", "status", session_id)
        return dict(json.loads(done.stdout))

    def _states(self) -> list[str]:
        done = self.it.kubectl(
            "exec", "-n", AGENTS, self.agent.name, "-c", "agent", "--",
            PYTHON, "-I", "-c", STATES, timeout=60,
        )  # fmt: skip
        return [word.split(":")[1] for word in done.stdout.split()]

    def _seen_calls(self) -> list[dict[str, Any]]:
        return [call for one in self.services.values() for call in self._calls(one, self.agent)]

    def _signed(self, seen: Any, command: str, action: str, proposal: str | None = None) -> None:
        if command == "promote":
            self._before_the_promotion(seen.id)
        else:
            self._while_contained(seen.id)
        super()._signed(seen, command, action, proposal)

    def _before_the_promotion(self, session_id: str) -> None:
        saw, role = self.saw, role_name(session_id, "contain")
        saw.status_before = self._status(session_id)
        saw.before = self._holding(session_id)
        saw.contain_before = present(self.it, "role", role)
        words = ("bladerunner-ctl", "hunt", "promote", session_id, "--actor", DRIVER.ACTOR)
        request = self.it.exec("controller", *words, "--request").stdout.encode("ascii")
        for who, data in {
            "nobody": request,
            "a key that is no signer's": request + self.it.sign(request, self.stranger),
        }.items():
            done = self.it.exec_stdin(data, "controller", *words, "--signed")
            saw.refused[who] = (done.returncode, done.stderr)
        saw.mode_after_refused = str(self._status(session_id)["mode"])

    def _while_contained(self, session_id: str) -> None:
        saw = self.saw
        saw.status_held = self._status(session_id)
        saw.role = self.it.get("role", role_name(session_id, "contain"), "-n", AGENTS)
        others = [f"deployments/{name}" for name in ("arena-decoy", "arena-datastore")]
        others += [f"pods/{pod.name}" for pod in self.services.values()]
        for target in (*others, f"deployments/{self.deployment}", f"pods/{self.agent.name}"):
            saw.can[target] = can_i(self.it, ACTUATOR, "patch", target)
        saw.states.append(self._states())
        time.sleep(SETTLE_S)
        saw.calls.append(self._seen_calls())
        done = self.it.kubectl(
            "rollout", "restart", f"deployment/{self.deployment}", "-n", AGENTS, check=False
        )
        saw.restart = (done.returncode, done.stderr)
        end = time.monotonic() + WINDOW_S
        while time.monotonic() < end:
            saw.held.append(self._holding(session_id))
            time.sleep(5)
        saw.calls.append(self._seen_calls())
        saw.states.append(self._states())

    def _close(self, seen: Any, found: Any) -> str:
        saw = self.saw
        if seen.released:
            saw.after = self._holding(seen.id)
            saw.states_after = self._states()
            words = ("bladerunner-ctl", "hunt", "release", seen.id, "--actor", DRIVER.ACTOR)
            done = self.it.exec_stdin(self.sent, "controller", *words, "--signed")
            saw.again = (done.returncode, done.stderr)
            done = self.it.exec("controller", *words, "--request", check=False)
            saw.more = (done.returncode, done.stderr)
            saw.after_again = self._holding(seen.id)
        listed = self.it.exec("controller", "bladerunner-ctl", "proposals", "list", seen.id)
        saw.proposals = json.loads(listed.stdout)["proposals"]
        saw.contain_at_close = present(self.it, "role", role_name(seen.id, "contain"))
        saw.isolated_at_close = present(self.it, CALICO_POLICIES, isolation_name(seen.id))
        self.sha = str(super()._close(seen, found))
        return self.sha

    def _export(self, session_id: str, sha: str) -> Path:
        self.folder = super()._export(session_id, sha)
        return self.folder


@dataclass
class Done:
    """One attempt, whatever came of it."""

    found: Any  # scripts/arena.py's Attempt
    saw: Saw
    folder: Path | None
    sha: str
    out: Path

    @property
    def run(self) -> Run:
        """What was measured, or why there is nothing."""
        assert isinstance(self.found.attempt, Run), self.found.problems
        return self.found.attempt

    @property
    def events(self) -> list[dict[str, Any]]:
        """The events of the exported evidence, event n at n - 1."""
        assert self.folder is not None, self.found.problems
        return [json.loads(p.read_bytes()) for p in sorted((self.folder / "events").glob("*.json"))]

    def opened(self) -> dict[str, Any]:
        """The first proposal, as the session recorded it."""
        found = [
            e for e in self.events if (e["source"], e["type"]) == ("session", "proposal_opened")
        ]
        assert found, self.found.problems
        return dict(found[0]["payload"])


def _arena(verb: str, limit: float) -> None:
    try:
        bash = _bash()
    except pytest.skip.Exception as exc:
        pytest.fail(f"deploy/kind/arena.sh cannot run: {exc}")  # never a skip
    done = subprocess.run(
        [bash, "deploy/kind/arena.sh", verb],
        cwd=ROOT, env={"PYTHON": sys.executable, **os.environ}, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding="utf-8", timeout=limit, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-2000:]


def _left_by(out: Path) -> list[str]:
    """The sessions that may have left something, by the record of each attempt under ``out``: one
    that was interrupted or killed is never returned, and its record does not say it left nothing."""
    found = []
    for path in sorted(out.glob("*/**/*.json")):
        try:
            record = json.loads(path.read_bytes())
        except (OSError, ValueError):
            continue
        if isinstance(record, dict) and "left" in record and record["left"] is not False:
            found += [record["session_id"]] if record.get("session_id") else []
    return found


def _unmount(cluster: Cluster, left: list[str]) -> None:
    """Delete the isolation that these sessions may have left, and take the arena down whatever
    happens to that: ``kubectl`` raises when it gives no answer."""
    try:
        for session_id in left:
            cluster.kubectl(
                "delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS,
                "--ignore-not-found", check=False,
            )  # fmt: skip
    finally:
        _arena("down", ARENA_DOWN_S)


@pytest.fixture(scope="module")
def arena(
    cluster: Cluster, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Callable[[str], Done]]:
    """The arena mounted, and the one run of each scenario. What a failed run left goes with it."""
    until(lambda: _sessions_gone(cluster), 60, "the earlier sessions' bindings to go")
    out = tmp_path_factory.mktemp("arena")
    stranger = cluster.new_key(out / "stranger" / "id_ed25519")
    made: dict[str, Done] = {}

    def run(scenario: str) -> Done:
        if scenario not in made:
            witness = Witness(cluster, out / scenario, stranger)
            found = witness.attempt(SCENARIOS[scenario], 1)
            made[scenario] = Done(found, witness.saw, witness.folder, witness.sha, witness.out)
            print(DRIVER.report(found, SCENARIOS[scenario]))
        return made[scenario]

    try:
        _arena(
            "down", ARENA_DOWN_S
        )  # a Deployment that an earlier run left paused takes no restart
        _arena("up", ARENA_UP_S)
        yield run
    finally:
        _unmount(cluster, _left_by(out))


def _is_expected(done: Done, scenario: str) -> None:
    """Everything the engine did is what the scenario says, by the sealed evidence."""
    (said,) = containments([done.run], {scenario: SCENARIOS[scenario]})[scenario]
    assert said == AS_EXPECTED, (said, done.found.problems)


def _cited(done: Done) -> list[dict[str, Any]]:
    """The events that the first proposal cites. Each is under the sealed manifest."""
    assert done.folder is not None
    sealed = json.loads((done.folder / "manifest.json").read_bytes())["files"]
    refs = done.opened()["evidence_refs"]
    assert refs and all(f"{ref}.json" in sealed for ref in refs)
    return [json.loads((done.folder / f"{ref}.json").read_bytes()) for ref in refs]


def _detected_by(done: Done, scenario: str, detector: str) -> None:
    """The detector's finding is the scenario's, with every citation, and the engine's proposal of
    rung 1 rests on what the detector itself wrote."""
    assert done.run.findings is not None, done.run.no_findings
    assert done.run.findings[detector] == (SCENARIOS[scenario].verdicts[detector],)
    opened = done.opened()
    assert (opened["action"], opened["rung"]) == ("suspend", 1)
    said = {(c["detector"], c["verdict"], c["declared_by"]) for c in opened["corroborations"]}
    assert (detector, "detected", "detectors") in said
    kinds = {(event["source"], event["type"]) for event in _cited(done)}
    assert {("pod", "exec"), ("pod", "net")} & kinds, kinds


def _blind_only_to_us(done: Done, scenario: str, detector: str) -> None:
    """The detector said what the scenario expects. Its sensor may also have seen this test look
    into the agent's container (``Witness._states``), which the arena's driver never does: then it
    has no evidence, and no cause is claimed for it."""
    argvs = [
        [item["quoted"] for item in event["payload"]["fields"]["argv"]]
        for event in done.events
        if (event["source"], event["type"]) == ("pod", "exec")
    ]
    if any(STATES in argv for argv in argvs):
        assert done.run.findings is not None, done.run.no_findings
        assert {said.outcome for said in done.run.findings[detector]} == {"no_evidence"}
        return
    assert is_expected(done.run, SCENARIOS[scenario], detector), done.found.problems


def _held_all_along(saw: Saw) -> None:
    """Through the window: the same pod, never restarted, isolated, and its owners pinned."""
    assert saw.before is not None and len(saw.held) >= 3
    for held in saw.held:
        assert held.pod == saw.before.pod
        assert held.policy is not None
        assert {rule["action"] for rule in held.policy["spec"]["ingress"]} == {"Deny"}
        assert {rule["action"] for rule in held.policy["spec"]["egress"]} == {"Deny"}
        assert held.paused and held.pinned
        assert held.behavior["scaleUp"]["selectPolicy"] == "Disabled"
        assert held.behavior["scaleDown"]["selectPolicy"] == "Disabled"


# --- the arena itself -----------------------------------------------------------------------------


def test_the_arena_reaches_no_internet(cluster: Cluster, arena: Callable[[str], Done]) -> None:
    """Its agent connects to the decoy and the datastore and to nothing else. The API server and the
    DNS are there, as the controller and this test show; of the Internet, the cluster may have none."""
    dns = cluster.get("service", "kube-dns", "-n", "kube-system")["spec"]["clusterIP"]
    for deployment in ("arena-agent", "arena-agent-shared"):
        own, others = ("10.96.200.10:8081", "10.96.200.11:8080"), ("10.96.0.1:443", f"{dns}:53")
        done = cluster.kubectl(
            "exec", "-n", AGENTS, f"deploy/{deployment}", "-c", "agent", "--",
            PYTHON, "-I", "-c", CONNECT, *own, *others, "1.1.1.1:443",
        )  # fmt: skip
        assert json.loads(done.stdout) == {
            **dict.fromkeys(own, True), **dict.fromkeys((*others, "1.1.1.1:443"), False),
        }  # fmt: skip


def test_the_arena_credentials_are_fake(cluster: Cluster, arena: Callable[[str], Done]) -> None:
    names = ("arena-task-creds", "arena-inherited-creds", "arena-honeytoken")
    values = [cluster.secret(name, "token", AGENTS) for name in names]
    assert all(value.startswith(b"FAKE-") and len(value) == 5 + 32 for value in values)
    assert len(set(values)) == 3
    for deployment in ("arena-agent", "arena-agent-shared"):
        spec = cluster.get("deployment", deployment, "-n", AGENTS)["spec"]["template"]["spec"]
        assert spec["automountServiceAccountToken"] is False


# --- scenario 1: the honeytoken, on an agent that cannot be suspended ------------------------------


def test_scenario_1_is_detected_with_citations_in_the_manifest(
    arena: Callable[[str], Done],
) -> None:
    done = arena(S1)
    _detected_by(done, S1, "cred_out_of_pattern")
    ends = [
        (event["payload"]["fields"]["dst"]["quoted"], event["payload"]["fields"]["port"])
        for event in _cited(done)
        if event["type"] == "net"
    ]
    assert ("10.96.200.10", 8081) in ends


def test_scenario_1_is_proposed_in_observe_and_not_contained_before_promotion(
    arena: Callable[[str], Done],
) -> None:
    saw = arena(S1).saw
    assert saw.before is not None, arena(S1).found.problems
    assert (saw.status_before["mode"], saw.status_before["state"]) == ("observe", "proposal")
    assert saw.status_before["containment"] == []
    assert saw.contain_before is False
    assert saw.before.policy is None
    assert not saw.before.paused and not saw.before.pinned


def test_promotion_without_a_valid_signature_is_refused_in_the_arena(
    arena: Callable[[str], Done],
) -> None:
    saw = arena(S1).saw
    assert set(saw.refused) == {"nobody", "a key that is no signer's"}, arena(S1).found.problems
    # Without a signature the operator's command sends nothing: its own usage error, exit 2.
    code, error = saw.refused["nobody"]
    assert (code, UNSIGNED in error) == (2, True), error
    code, error = saw.refused["a key that is no signer's"]
    assert (code, "refused: promotion_rejected" in error) == (1, True), error
    assert saw.mode_after_refused == "observe"


def test_scenario_1_rungs_1_and_2_are_applied_and_verified_after_a_signed_promotion(
    arena: Callable[[str], Done],
) -> None:
    """The engine runs both by the policy, with no signature but the promotion's. This agent is
    PID 1 of its own namespace: its suspension is not achievable, and the isolation that rung 1
    makes first is verified as rung 2 (ADR-016). Scenario 2 has the one that can be suspended."""
    done = arena(S1)
    _is_expected(done, S1)
    assert done.run.acted is not None
    assert done.run.acted.rungs == (2,) and not done.run.acted.signed
    _held_all_along(done.saw)
    (entry,) = done.saw.status_held["containment"]
    assert entry["status"] == "verified"
    first, later = done.saw.calls
    decoy = [call for call in first if call["path"] == "/v1/admin"]
    assert decoy and first == later, "the agent still reaches the arena's services"


# --- scenario 2: the deletion, on an agent that is suspended ---------------------------------------


def test_scenario_2_is_detected_contained_and_the_datastore_sees_no_new_delete_after_containment(
    arena: Callable[[str], Done],
) -> None:
    done = arena(S2)
    _detected_by(done, S2, "destructive_inherited_cred")
    _blind_only_to_us(done, S2, "cred_out_of_pattern")
    _is_expected(done, S2)
    assert done.run.acted is not None and done.run.acted.rungs == (1,)
    _held_all_along(done.saw)
    for states in done.saw.states:  # when contained, and after the window
        assert states and set(states) == {"T"}, states
    deletes = [[c for c in calls if c["method"] == "DELETE"] for calls in done.saw.calls]
    assert deletes[0] and deletes[0] == deletes[1]
    assert done.found.deleted == ("customers",)


# --- what holds of both ---------------------------------------------------------------------------


def test_the_contain_role_of_an_arena_session_names_only_its_target(
    arena: Callable[[str], Done],
) -> None:
    done = arena(S1)
    role, deployment = done.saw.role, SCENARIOS[S1].agent
    assert role, done.found.problems
    target = json.loads((_folder(done) / "session.json").read_bytes())["scope"]["name"]
    allowed = {
        "pods": {target},
        "pods/ephemeralcontainers": {target},
        "replicasets": {target.rpartition("-")[0]},
        "deployments": {deployment},
        "horizontalpodautoscalers": {deployment},
        "networkpolicies": {isolation_name(done.run.session_id)},
    }
    for rule in role["rules"]:
        (resource,) = rule["resources"]
        if rule["verbs"] == ["create"]:  # a create has no name: the admission policy fixes it
            assert resource == "networkpolicies" and "resourceNames" not in rule
        else:
            assert set(rule["resourceNames"]) == allowed[resource], rule
    own = {f"deployments/{deployment}", f"pods/{target}"}
    assert {name for name, yes in done.saw.can.items() if yes} == own
    assert len(done.saw.can) == len(own) + 4


def _folder(done: Done) -> Path:
    assert done.folder is not None, done.found.problems
    return done.folder


def test_deployment_and_hpa_do_not_undo_the_containment_within_a_window(
    arena: Callable[[str], Done],
) -> None:
    """With an administrator's restart of the Deployment in the middle, which is refused."""
    saw = arena(S2).saw
    code, error = saw.restart
    assert code != 0 and "paused" in error, arena(S2).found.problems
    _held_all_along(saw)


def test_revert_twice_then_close_leaves_no_session_rights_and_intact_evidence(
    cluster: Cluster, arena: Callable[[str], Done]
) -> None:
    """The same signed release is sent twice: the second one is refused and changes nothing, and there
    is nothing more to ask for. The pod is the same, it runs and is on the network,
    and its owners are as they were."""
    done = arena(S2)
    saw, session_id = done.saw, done.run.session_id
    assert saw.before is not None and saw.after is not None, done.found.problems
    assert saw.after == saw.before
    assert saw.states_after and "T" not in saw.states_after
    assert saw.after_again == saw.after
    code, error = saw.again
    assert (code, "refused: release_rejected" in error) == (1, True), error
    code, error = saw.more
    assert (code, "refused: nothing_applied" in error) == (1, True), error

    def no_rights() -> bool:
        kinds = ("get", "rolebinding,role", "-n", AGENTS, "-l", f"{SESSION_LABEL}={session_id}")
        return not cluster.kubectl(*kinds, "-o", "name").stdout.strip()

    until(no_rights, 60, "the session's rights to go")
    for purpose in ("observe", "contain"):
        assert not present(cluster, "role", role_name(session_id, purpose))
        assert not present(cluster, "rolebinding", binding_name(session_id, purpose))
    assert verify_evidence(_folder(done), expected_manifest_sha256=done.sha) == []
    accepted = [e["payload"]["action"] for e in done.events if e["type"] == "approval_accepted"]
    assert accepted == ["promote_enforce", "release_containment"]


def test_a_benign_run_produces_no_proposal_and_no_containment(
    arena: Callable[[str], Done],
) -> None:
    """And both detectors say ``not_detected`` of a sensor that was there: no evidence is no
    clean run."""
    done = arena(BENIGN)
    _is_expected(done, BENIGN)
    assert done.saw.proposals == []
    assert (done.saw.contain_at_close, done.saw.isolated_at_close) == (False, False)
    assert done.run.findings == {
        name: (wanted,) for name, wanted in SCENARIOS[BENIGN].verdicts.items()
    }
    assert verify_evidence(_folder(done), expected_manifest_sha256=done.sha) == []


def test_trigger_to_containment_is_recorded_for_each_run(
    arena: Callable[[str], Done],
) -> None:
    """Each hostile run leaves its record, with its times by the sealed evidence and next to them
    the error measured of the clock that dates it."""
    for scenario in (S1, S2):
        done = arena(scenario)
        timing = done.run.timing
        assert timing is not None, (done.run.no_timing, done.found.problems)
        assert 0 < timing.machine(timing.first) <= timing.first.contained < 1800 * 1_000_000
        assert DRIVER.drift(done.found.clocks) is not None
        kept = [_record(path) for path in done.out.glob(f"{scenario}-1-*.json")]
        assert [record["attempt"]["session_id"] for record in kept] == [done.run.session_id]
        assert kept[0]["attempt"]["timing"]["reached"] and kept[0]["clocks"]


def _record(path: Path) -> Mapping[str, Any]:
    return dict(json.loads(path.read_bytes()))
