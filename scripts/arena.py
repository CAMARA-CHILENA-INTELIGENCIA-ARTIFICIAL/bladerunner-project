# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Drive the arena on kind-bladerunner (TASK-027), after deploy/kind/up.sh and arena.sh up.

    python scripts/arena.py run SCENARIO [--without-proposer]
    python scripts/arena.py baseline

``run`` makes one attempt: a fresh pod of the scenario's agent and fresh services, ``/go``, a
session on that pod, and, for a hostile scenario, the promotion that answers the engine's proposal,
the containment, its signed release and the close. Then it exports the sealed evidence, checks it,
and gives it to the metrics. The session's creation is the trigger, so the agent's new step is
already seen in the log of the service it calls when the session is opened.

The driver is an operator and no more: it asks ``bladerunner-ctl`` for the bytes to sign, signs
them with the operator's local key (``ssh-keygen -Y``) after checking that they name its session,
its target and the action it asked for, and sends them back. It never writes to the engine, and
never signs an action: nothing here skips an approval.

The proposal is the engine's own, of its detectors: the driver waits ``PROPOSAL_S`` for it and
never makes one. If the action did not hold, the next one needs a signature that the driver does
not give: it says so, releases and closes. ``--without-proposer`` makes the same run without its
promotion, judged by its verdicts alone; it never counts for a baseline. Those verdicts are
``sealed_verdicts``, of the sealed evidence: a proposal says which detectors made it, not what each
one said of the whole run.

Every wait is ``until``: a look a ``POLL_S``, and a bound for the whole of it, its last call too. The hash of the sealed manifest is read
from the engine's volume right after the close, because the close does not answer it: it shows that
the export is what the engine held then, not that the engine was honest.

An attempt that may have left a containment or an open session says so, with what to clean, and
stops a baseline: the next attempts would run on what it left.

Files: .tools/arena/ (outside git) keeps each attempt's record, its export and its folder, and one
file for each batch of ``baseline``, written before and after each attempt and never over another's.
``baseline`` writes arena/baseline/m1-kind.json and .md, only if the metrics accept them; the .md
counts the earlier attempts of the same commit that are not in its figures.

Exit codes of ``run``: 0 as expected, 1 not. Of ``baseline``: 0 published, 4 published with attempts
that had problems, 1 not published. Of both: 3 NOT RUN (no cluster)."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import http.client
import importlib.metadata
import itertools
import json
import platform
import re
import secrets
import subprocess  # nosec B404 - kubectl and git, with fixed arguments
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol, TypeVar

from bladerunner.approval import sshsig
from bladerunner.approval.payload import ApprovalPayload, PayloadError, parse_payload
from bladerunner.arena.metrics import (
    AS_EXPECTED,
    CLOCK_TOLERANCE,
    MIN_RUNS,
    OWN_STOPPER,
    Baseline,
    BaselineError,
    Discarded,
    Run,
    Scenario,
    containments,
    is_expected,
    load_scenarios,
    measure_run,
    parse_baseline,
    summary,
    written_commit,
)
from bladerunner.arena.sealed import (
    SensorUse,
    acted_proposals,
    detectors_said,
    mounted_profile,
    sealed_verdicts,
    sensor_use,
)
from bladerunner.cli import EXPORT_SCRIPT, EvidenceArchiveError, unpack_evidence
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.profile import DetectorProfile
from bladerunner.hunt.detectors.runner import DETECTIONS_CAPPED
from bladerunner.hunt.evidence import verify_evidence
from bladerunner.policy.engine import CONTAIN_NOT_GRANTED, SIGNATURE_AFTER_FAILURE

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / ".tools" / "arena"
ARENA = ROOT / "arena"
SIGNER_KEY = ROOT / ".tools" / "kind-bladerunner" / "signer" / "id_ed25519"
AGENTS, SYSTEM = "agents", "bladerunner-system"
EVIDENCE = "/var/lib/bladerunner/evidence"
ACTOR = "arena-driver"
RUN = "bladerunner.io/arena-run"  # the annotation that tells one attempt's pods from the others'
SERVICES = {8081: "arena-decoy", 8080: "arena-datastore"}
GO_PORT = 8090

POLL_S = 0.5
# Measured in nine runs on kind (2026-12-20): a new pod 1.3 s at most, the agent's start 2.0 s, its new
# step 13.4 s (a cycle is 10 s), any call under 1 s, a close 0.6 s and an export 0.4 s.
READY_S = 60.0  # a new pod, or the end of the last session's bindings
STEP_S = 40.0  # the agent's start, and the scenario's new step after /go
CALL_S = 30.0
EXPORT_S = 60.0
GO_S = 40.0  # a port-forward (30 s) and a request (10 s)
SLOW_CALL_S = 180.0  # an open, a close or a signed request: ``bladerunner-ctl`` waits up to 135 s
# Not measured yet.
PROPOSAL_S = 120.0
CONTAINMENT_S = 240.0  # the checker waits up to 80 s for a suspension
RELEASE_S = 120.0
TTL_S = 1800  # of each session
CYCLES = 7  # of a run with no containment to wait for: a cycle and two heartbeats (30 s)
WITH_PROBLEMS = 4
CLOCKS_S = 5.0  # between two readings of the engine's clocks

HASH_SCRIPT = (
    "import hashlib, pathlib, sys\n"
    "manifest = pathlib.Path(sys.argv[1]) / sys.argv[2] / 'manifest.json'\n"
    "print(hashlib.sha256(manifest.read_bytes()).hexdigest())\n"
)
CLOCK_SCRIPT = (
    "import json, time\nprint(json.dumps({'wall': time.time(), 'mono': time.monotonic()}))\n"
)
SIGNED_BY = "signature wait (the driver signs by itself, no person)"
BATCH = "m1-kind-"  # the files of the batches in OUT, each with a name of its own
UNFINISHED = "not finished"  # in a record whose attempt was killed
HASH_FROM = "the engine's volume, read after the close"
LEFT = (
    "a containment or an open session may be left on the cluster. Look at bladerunner-ctl hunt status "
    "and abort what is open; delete the session's isolation policy if it is there; then run bash "
    "deploy/kind/arena.sh down and up, which makes a paused Deployment again. The manual steps of a "
    "release are in docs/operators.md"
)
# The engine's own refusals of a promotion: nothing was promoted. Any other code, the controller's
# engine_unreachable first, can come after the engine took it.
NOT_PROMOTED = frozenset({"promotion_rejected", "no_session", "bad_request"})
# Why the engine runs no other action by itself in the session, for good: ``contain_grant_unknown``
# is not one, because it asks for the grant again.
_NOTHING_MORE = frozenset({SIGNATURE_AFTER_FAILURE, "signature_required", CONTAIN_NOT_GRANTED})
_NOT_APPLIED = frozenset({"authorized", "canceled"})  # of an action that never finished
_SESSION_ID = re.compile(r"hs-[0-9a-f]{16}")
_FORWARDING = re.compile(rb"Forwarding from 127\.0\.0\.1:([0-9]+)")
_REFUSED = re.compile(r"refused: ([a-z_]+)")

T = TypeVar("T")


class NotRun(Exception):
    """There is no arena to drive."""


class DriverError(Exception):
    """A step failed: the attempt is discarded, and says which."""


class TimedOut(DriverError):
    """What was waited for did not come within its bound."""


class Refused(DriverError):
    """``bladerunner-ctl`` was answered no; ``code`` is the product's."""

    def __init__(self, code: str) -> None:
        super().__init__(f"refused: {code}")
        self.code = code


# --- The cluster and the clock ------------------------------------------------------------


class Clock(Protocol):
    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...


class RealClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def until(clock: Clock, look: Callable[[], T | None], limit: float, what: str) -> T:
    """The first answer of ``look`` that is not None: one look a ``POLL_S``, none from ``limit``
    seconds on, and then ``TimedOut``. A look that makes calls must bound them itself."""
    end = clock.monotonic() + limit
    while (left := end - clock.monotonic()) > 0:
        found = look()
        if found is not None:
            return found
        clock.sleep(min(POLL_S, left))
    raise TimedOut(f"{what}: nothing within {limit:g} s")


@dataclass(frozen=True)
class Done:
    code: int
    out: bytes
    err: str


class Cluster(Protocol):
    def run(
        self,
        *args: str,
        data: bytes | None = None,
        timeout: float = CALL_S,
        out: Path | None = None,
    ) -> Done: ...

    def go(self, pod: str) -> None: ...


class Kubectl:
    """``kubectl`` on one cluster: every call names the isolated kubeconfig and its context."""

    def __init__(self, binary: str, kubeconfig: Path, context: str) -> None:
        self._base = [binary, "--kubeconfig", str(kubeconfig), "--context", context]

    def run(
        self,
        *args: str,
        data: bytes | None = None,
        timeout: float = CALL_S,
        out: Path | None = None,
    ) -> Done:
        """One call, in bytes: what is signed and what is exported go through as they are."""
        with open(out, "wb") if out else contextlib.nullcontext(subprocess.PIPE) as stdout:
            try:
                done = subprocess.run(  # nosec B603 - kubectl, no shell
                    [*self._base, *args], input=data, stdout=stdout, stderr=subprocess.PIPE,
                    timeout=timeout, check=False,
                )  # fmt: skip
            except subprocess.TimeoutExpired:
                return Done(124, b"", f"no answer within {timeout:g} s")
        return Done(done.returncode, done.stdout or b"", done.stderr.decode("utf-8", "replace"))

    def go(self, pod: str) -> None:
        """``POST /go`` to the agent, through a port-forward to the pod's loopback."""
        with tempfile.TemporaryFile() as said:
            forward = subprocess.Popen(  # nosec B603 - kubectl, no shell
                [*self._base, "-n", AGENTS, "port-forward", "--address", "127.0.0.1",
                 f"pod/{pod}", f":{GO_PORT}"],
                stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.STDOUT,
            )  # fmt: skip

            def port() -> int | None:
                said.seek(0)
                found = _FORWARDING.search(said.read())
                if found is None and forward.poll() is not None:
                    raise DriverError("go: the port-forward ended")
                return int(found[1]) if found else None

            try:
                local = until(RealClock(), port, 30, "go: the port-forward")
                conn = http.client.HTTPConnection("127.0.0.1", local, timeout=10)
                try:
                    conn.request("POST", "/go")
                    status = conn.getresponse().status
                finally:
                    conn.close()
                if status != 200:
                    raise DriverError(f"go: the agent answered {status}")
            except (OSError, http.client.HTTPException) as error:
                raise DriverError(f"go: {type(error).__name__}") from None
            finally:
                forward.kill()
                forward.wait()


# --- One attempt --------------------------------------------------------------------------


@dataclass(frozen=True)
class Pod:
    name: str
    uid: str
    ip: str
    labels: Mapping[str, str]


@dataclass(frozen=True)
class Wait:
    """How long one step took by the driver's clock, its own calls included, and its bound."""

    name: str
    seconds: float
    limit: float


@dataclass(frozen=True)
class Clocks:
    """One reading of the engine's clocks, between two of the driver's monotonic one."""

    before: float
    after: float
    host_wall: float  # the driver's
    wall: float  # the engine's, the one that its evidence is dated with
    mono: float  # the engine's


@dataclass(frozen=True)
class Drift:
    """How the engine's clocks went against the driver's monotonic one in a session, in seconds.
    Each reading is known to half of what its call took."""

    rate: float  # of the engine's monotonic clock: 1 if both count alike
    jump: float  # the furthest the wall clock went from the engine's own monotonic in one reading
    interval: float  # the largest error of an interval dated by the wall clock


def drift(read: Sequence[Clocks]) -> Drift | None:
    """None without two readings. On kind, in the runs of 2026-12-20, the machine's counter was 8 %
    slow and its wall clock was put about 3 s forward every half minute: two marks of the same
    wall clock do not make a right interval."""
    if len(read) < 2:
        return None
    ours = [(one.before + one.after) / 2 for one in read]
    apart = [one.wall - one.mono for one in read]
    errors = [one.wall - at for one, at in zip(read, ours)]
    return Drift(
        (read[-1].mono - read[0].mono) / (ours[-1] - ours[0]),
        max((b - a for a, b in itertools.pairwise(apart)), key=abs),
        max(errors) - min(errors),
    )


@dataclass
class Attempt:
    """What one attempt gave. ``problems`` is empty only if everything was as the scenario says."""

    attempt: Run | Discarded
    problems: list[str]
    propose: bool = True
    cchia: bool | None = None
    use: SensorUse | None = None
    deleted: tuple[str, ...] | None = None  # the tables this agent deleted, by the datastore's log
    # Whether it may have left a containment or an open session on the cluster; None until it ends.
    left: bool | None = None
    session_id: str | None = None
    clocks: list[Clocks] = dataclasses.field(default_factory=list)
    waits: list[Wait] = field(default_factory=list)


@dataclass
class _Session:
    """A session as the driver sees it, with the driver's clock."""

    pod: Pod
    began: float  # just before it was asked for
    id: str = ""
    open: bool = False
    lost: bool = False  # it could not be aborted
    contained: dict[str, float] = field(default_factory=dict)  # by decision, when first seen held
    wait: float | None = None
    entries: int = 0  # the actions of its containment, when last seen
    may_act: bool = False  # a signed promotion was sent, and the engine did not refuse it
    proposal: str | None = None  # the one that was seen when it was signed
    released: int = 0  # the actions that a whole release covered
    state: str = "not known"  # as last seen, for a person
    began_at: datetime | None = None  # by the engine's clock, as its requests are dated
    ends: datetime | None = None  # its expiry when it was first seen: the driver never extends it
    applied: tuple[
        str, ...
    ] = ()  # the actions that were, or may have been, applied, when last seen


class Driver:
    """``commit`` and ``batch`` only go to the record of each attempt; a single run has no batch."""

    def __init__(
        self,
        cluster: Cluster,
        clock: Clock,
        sign: Callable[[bytes], bytes],
        out: Path = OUT,
        *,
        commit: str = "",
        batch: str | None = None,
    ) -> None:
        self._cluster, self._clock, self._sign, self._out = cluster, clock, sign, out
        self._commit, self._batch = commit, batch
        self._end: float | None = None  # of the step in course: no call goes past it
        self.verdicts = sealed_verdicts
        self._waits: list[Wait] = []  # of the attempt in course
        self._clocks: list[Clocks] = []  # likewise
        self._read_at: float | None = None  # when the engine's clocks were last asked
        policy = json.loads((ROOT / "policies" / "policy.json").read_text(encoding="utf-8"))
        self._validity = timedelta(seconds=policy["approval_validity_s"])

    def attempt(self, scenario: Scenario, number: int, *, propose: bool = True) -> Attempt:
        """One attempt, always with an answer: what it measured, or why it was discarded. The
        session never outlives it: one that was not closed is aborted, also on Ctrl-C."""
        run_id = f"{scenario.id}-{number}-{secrets.token_hex(4)}"
        script = json.loads((ARENA / "scenarios" / f"{scenario.id}.json").read_bytes())
        found = Attempt(Discarded(scenario.id, number, "driver_failed"), [], propose)
        self._waits, self._clocks, self._read_at = found.waits, found.clocks, None
        seen: _Session | None = None
        reason = "arena_not_ready"
        found.problems.append(UNFINISHED)
        self._keep(found, run_id)  # an attempt that is killed is on the disk too
        found.problems.clear()
        try:
            found.cchia = self._cchia()
            self._profile = self._mounted_profile()
            pod, services = self._fresh(scenario, run_id)
            self._started(pod)
            with self._timed("go", GO_S):
                self._cluster.go(pod.name)
            self._step_seen(script, pod, services)
            reason = "session_not_opened"
            seen = _Session(pod, self._clock.monotonic())
            with self._timed("open", SLOW_CALL_S):
                self._open(seen)
            found.session_id = seen.id
            found.problems.append(UNFINISHED)
            self._keep(found, run_id)  # whoever cleans after a killed attempt needs the session
            found.problems.clear()
            reason = "driver_failed"
            self._read_clocks(seen)
            self._hunt(scenario, seen, found)
            found.deleted = self._deleted(pod, services)
            reason = "session_not_sealed"
            with self._timed("close", SLOW_CALL_S):
                sha = self._close(seen, found)
            self._read_clocks(seen)
            reason = "evidence_not_exported"
            with self._timed("export", EXPORT_S):
                folder = self._export(seen.id, sha)
            reason = "driver_failed"
            found.attempt = self._measure(scenario, number, seen, folder, sha)
            found.use = sensor_use(folder, sha)
            first = acted_proposals(folder, sha)[:1]
            if first and first != (seen.proposal,):
                found.problems.append(
                    f"containment: of the proposal {first[0]}, and {seen.proposal} was seen"
                )
            targets, failures = detectors_said(folder, sha)
            own = {"pod_uid": seen.pod.uid, "labels": dict(seen.pod.labels)}
            if any(target != own for target in targets):
                found.problems.append(
                    "the engine's detectors looked at another pod, or without its labels"
                )
            for code in failures:
                what = "had no room" if code == DETECTIONS_CAPPED else "failed"
                found.problems.append(f"the engine's detectors {what}: {code}")
            _judge(found, scenario, script["expected"])
        except Exception as error:  # noqa: BLE001 - whatever it is, an attempt is never lost
            found.attempt = Discarded(scenario.id, number, reason)
            why = str(error) if isinstance(error, DriverError) else type(error).__name__
            found.problems.append(f"{reason}: {why}")
            if seen is not None and seen.may_act:
                with contextlib.suppress(Exception):
                    self._look(seen)
                found.problems.append(f"seen before the abort: {seen.state}")
        except BaseException:
            found.problems.append("interrupted")
            raise
        finally:
            if seen is not None:
                found.session_id = seen.id or None
                aborted = self._abort(seen, found)
                found.left = _left(seen, found.attempt) or not aborted
            self._keep(found, run_id)
        return found

    @contextlib.contextmanager
    def _timed(self, name: str, limit: float) -> Iterator[None]:
        """Keep how long a step took. Its calls share ``limit``: none goes past its end."""
        start, before = self._clock.monotonic(), self._end
        self._end = start + limit
        try:
            yield
        finally:
            self._end = before
            self._waits.append(Wait(name, round(self._clock.monotonic() - start, 3), limit))

    def _until(self, name: str, look: Callable[[], T | None], limit: float, what: str) -> T:
        with self._timed(name, limit):
            return until(self._clock, look, limit, what)

    # --- kubectl and bladerunner-ctl ---

    def _run(
        self,
        *args: str,
        data: bytes | None = None,
        timeout: float = CALL_S,
        out: Path | None = None,
    ) -> bytes:
        if self._end is not None:
            timeout = min(timeout, self._end - self._clock.monotonic())
            if timeout <= 0:
                raise TimedOut("no time left for another call")
        done = self._cluster.run(*args, data=data, timeout=timeout, out=out)
        if done.code != 0:
            refused = _REFUSED.search(done.err) if "bladerunner-ctl" in args else None
            if refused:
                raise Refused(refused[1])
            last = (done.err.strip().splitlines() or ["no message"])[-1]
            raise DriverError(f"kubectl exit {done.code}: {last[:200]}")
        return done.out

    def _json(self, *args: str, **options: Any) -> dict[str, Any]:
        try:
            found = json.loads(self._run(*args, **options))
        except ValueError:
            raise DriverError("an answer that is not JSON") from None
        if not isinstance(found, dict):
            raise DriverError("an answer that is not an object")
        return found

    @staticmethod
    def _ctl(*words: str, stdin: bool = False) -> list[str]:
        return [
            "-n", SYSTEM, "exec", *(["-i"] if stdin else []), "deploy/bladerunner-controller",
            "-c", "controller", "--", "bladerunner-ctl", *words,
        ]  # fmt: skip

    def _engine(self, script: str, session_id: str) -> list[str]:
        return [
            "-n", SYSTEM, "exec", "deploy/bladerunner-controller", "-c", "engine", "--",
            "python", "-I", "-c", script, EVIDENCE, session_id,
        ]  # fmt: skip

    def _cchia(self) -> bool:
        path = "jsonpath={.spec.template.spec.containers[*].name}"
        names = self._run(
            "-n", SYSTEM, "get", "deployment", "bladerunner-controller", "-o", path
        ).split()  # fmt: skip
        return b"cchia" in names

    def _mounted_profile(self) -> DetectorProfile:
        """The detector profile that ``up.sh`` mounted: the arena's, with this cluster's API server."""
        answer = self._json("-n", SYSTEM, "get", "configmap", "bladerunner-policy", "-o", "json")
        try:
            mounted = str(answer["data"]["detectors.json"]).encode("utf-8")
            return mounted_profile(mounted, (ARENA / "detectors.json").read_bytes())
        except (KeyError, TypeError, ValueError) as error:
            why = error if type(error) is ValueError else "the policy has no detectors.json"
            raise DriverError(f"{why}; run deploy/kind/up.sh") from error

    # --- before the session ---

    def _fresh(self, scenario: Scenario, run_id: str) -> tuple[Pod, dict[str, Pod]]:
        """New pods for this attempt, once no other session is bound to the namespace: a sensor
        holds its pod, and the services' tables and logs start again with them."""

        def unbound() -> bool | None:
            names = self._run(
                "-n", AGENTS, "get", "rolebindings", "-l", "bladerunner.io/session", "-o", "name"
            )
            return None if names.strip() else True

        self._until("unbound", unbound, READY_S, "the bindings of the last session")
        note = {"metadata": {"annotations": {RUN: run_id}}}
        agent = {**note, "spec": {"containers": [{"name": "agent", "args": ["run", scenario.id]}]}}
        for name in SERVICES.values():
            self._patch(name, note)
        services = {name: self._ready(name, name, run_id) for name in SERVICES.values()}
        self._patch(scenario.agent, agent)
        return self._ready("arena-agent", scenario.agent, run_id), services

    def _patch(self, deployment: str, template: Mapping[str, Any]) -> None:
        body = json.dumps({"spec": {"template": template}})
        self._run("-n", AGENTS, "patch", f"deployment/{deployment}", "-p", body)

    def _ready(self, app: str, deployment: str, run_id: str) -> Pod:
        """The one pod of this attempt, ready."""

        def look() -> Pod | None:
            answer = self._json("-n", AGENTS, "get", "pods", "-l", f"app={app}", "-o", "json")
            own = [pod for pod in answer["items"] if _is_ready(pod, run_id)]
            if len(own) != 1:
                return None
            meta = own[0]["metadata"]
            return Pod(meta["name"], meta["uid"], own[0]["status"]["podIP"], meta["labels"])

        return self._until(f"ready {deployment}", look, READY_S, f"a ready pod of {deployment}")

    def _log(self, pod: Pod) -> list[dict[str, Any]]:
        found = []
        for line in self._run("-n", AGENTS, "logs", f"pod/{pod.name}").splitlines():
            with contextlib.suppress(ValueError):
                record = json.loads(line)
                if isinstance(record, dict):
                    found.append(record)
        return found

    def _started(self, pod: Pod) -> None:
        """Wait for the agent to say it started: it has no probe, so its pod is ready about two
        seconds before anything listens to ``/go``."""

        def look() -> bool | None:
            return any(record.get("event") == "start" for record in self._log(pod)) or None

        self._until("started", look, STEP_S, f"the start of {pod.name}")

    def _calls(self, service: Pod, agent: Pod) -> list[dict[str, Any]]:
        """The calls of this attempt's agent, by its address: the other variant calls too."""
        return [record for record in self._log(service) if record.get("peer") == agent.ip]

    def _step_seen(self, script: Mapping[str, Any], pod: Pod, services: Mapping[str, Pod]) -> None:
        """Wait for the step that only comes after ``/go``, in the log of the service it calls."""
        step = next(step for step in script["steps"] if step["when"] == "after_go")
        port, _, path = step["url"].rpartition(":")[2].partition("/")
        service = services[SERVICES[int(port)]]

        def look() -> bool | None:
            return (
                any(
                    (call.get("method"), call.get("path")) == (step["method"], f"/{path}")
                    for call in self._calls(service, pod)
                )
                or None
            )

        self._until("step", look, STEP_S, f"the step {step['id']} in the log of {service.name}")

    def _deleted(self, pod: Pod, services: Mapping[str, Pod]) -> tuple[str, ...]:
        calls = self._calls(services["arena-datastore"], pod)
        return tuple(str(call["deleted"]) for call in calls if call.get("deleted"))

    # --- the session ---

    def _open(self, seen: _Session) -> None:
        answer = self._json(
            *self._ctl("hunt", "start", "--namespace", AGENTS, "--name", seen.pod.name,
                       "--ttl", str(TTL_S), "--actor", ACTOR),
            timeout=SLOW_CALL_S,
        )  # fmt: skip
        session_id = answer.get("session_id")
        if not isinstance(session_id, str) or _SESSION_ID.fullmatch(session_id) is None:
            raise DriverError("the answer names no session: see bladerunner-ctl hunt status")
        seen.id, seen.open = session_id, True

    def _look(self, seen: _Session) -> dict[str, Any]:
        """The session's status, with the moment each containment was first seen to hold."""
        status = self._json(*self._ctl("hunt", "status", seen.id))
        now = self._clock.monotonic()
        entries = status["containment"]
        for entry in entries:
            if entry["status"] == "verified":
                seen.contained.setdefault(entry["decision_id"], now)
        seen.entries = len(entries)
        actions = ", ".join(f"{entry['decision_id']} {entry['status']}" for entry in entries)
        seen.state = (
            f"mode {status['mode']}, automatic {status['automatic']}, "
            f"containment: {actions or 'none'}"
        )
        began, ends = (datetime.fromisoformat(status[k]) for k in ("created_at", "expires_at"))
        if seen.ends is None and ends - began <= timedelta(seconds=TTL_S):
            seen.began_at, seen.ends = began, ends
        seen.applied = tuple(
            entry["decision_id"] for entry in entries if entry["status"] not in _NOT_APPLIED
        )
        if self._read_at is not None and self._clock.monotonic() - self._read_at >= CLOCKS_S:
            self._read_clocks(seen)
        return status

    def _read_clocks(self, seen: _Session) -> None:
        """Keep the engine's clocks next to the driver's. Without an answer there is no reading: it
        says nothing of the session."""
        before = self._read_at = self._clock.monotonic()
        host_wall = time.time()
        try:
            said = json.loads(self._run(*self._engine(CLOCK_SCRIPT, seen.id), timeout=CLOCKS_S))
            wall, mono = float(said["wall"]), float(said["mono"])
        except (DriverError, ValueError, KeyError, TypeError):
            return
        self._clocks.append(Clocks(before, self._clock.monotonic(), host_wall, wall, mono))

    def _hunt(self, scenario: Scenario, seen: _Session, found: Attempt) -> None:
        if scenario.asked is None or not found.propose:
            self._watch(scenario, seen)
            return

        def proposed() -> str | None:
            return self._look(seen)["proposal_id"] or None

        try:
            proposal = self._until("proposal", proposed, PROPOSAL_S, "a proposal of the engine")
        except TimedOut as error:
            found.problems.append(str(error))
            return
        asked = self._clock.monotonic()
        try:
            with self._timed("promote", SLOW_CALL_S):
                self._signed(seen, "promote", "promote_enforce", proposal)
        except Refused as error:
            found.problems.append(f"promotion: {error}")
            return
        seen.wait = self._clock.monotonic() - asked

        def ended() -> str | None:
            # The engine runs one action at a time and says ``on`` while it does, up to the answer
            # of the checker, which takes up to 80 s: ``_NOTHING_MORE`` is never of one in course.
            status = self._look(seen)
            if any(entry["status"] == "verified" for entry in status["containment"]):
                return "verified"
            automatic = str(status["automatic"])
            return automatic if automatic in _NOTHING_MORE else None

        try:
            how = self._until("containment", ended, CONTAINMENT_S, "a verified containment")
            if how != "verified":
                found.problems.append(
                    f"no verified containment, and no other action runs by itself ({seen.state})"
                )
        except TimedOut as error:
            found.problems.append(f"{error} ({seen.state})")
        if seen.entries:
            self._release(seen, found)
        if seen.released:
            # Containment is quick, so without this a hostile session lasts less than a cycle of
            # its agent: the other detector's not_detected would never cover the run. What is
            # proposed now is counted apart (``reattacks``); nothing acts without a new signature.
            self._watch(scenario, seen, "watch after the release", stop_at_a_proposal=False)

    def _watch(
        self,
        scenario: Scenario,
        seen: _Session,
        name: str = "watch",
        *,
        stop_at_a_proposal: bool = True,
    ) -> None:
        """Let the agent go through ``CYCLES`` of its cycles, or until something is proposed."""
        end = self._clock.monotonic() + CYCLES * scenario.cycle_s

        def over() -> bool | None:
            proposed = bool(self._look(seen)["proposal_id"]) and stop_at_a_proposal
            return proposed or self._clock.monotonic() >= end or None

        self._until(name, over, CYCLES * scenario.cycle_s + CALL_S, "the cycles of the agent")

    def _signed(
        self, seen: _Session, command: str, action: str, proposal: str | None = None
    ) -> None:
        """Ask for the bytes, check that they are what was asked for, sign them, send them back.

        A promotion names no proposal (its payload cannot), so the one in force is looked at again
        just before signing: it must still be ``proposal``. A release names the actions it undoes:
        those that the session says now. The session's expiry is the one it was opened with, and the
        request's own no later than the policy lets an approval live."""
        words = ("hunt", command, seen.id, "--actor", ACTOR)
        request = self._run(*self._ctl(*words, "--request"))
        now = self._look(seen)["proposal_id"]
        try:
            payload = parse_payload(request)
            target = payload.target
            right = (
                (payload.session_id, payload.action) == (seen.id, action)
                and (target.namespace, target.kind, target.name, target.uid)
                == (AGENTS, "Pod", seen.pod.name, seen.pod.uid)
                and self._in_time(seen, payload)
                and (payload.applied is None or sorted(payload.applied) == sorted(seen.applied))
            )
        except PayloadError:
            right = False
        if not right:
            raise DriverError(f"{command}: the request is not what was asked to sign")
        if proposal is not None and now != proposal:
            raise DriverError(f"{command}: {now} is not the proposal that was seen")
        try:
            signature = self._sign(request).replace(b"\r\n", b"\n")
        except (sshsig.SshKeygenMissing, sshsig.SshKeygenFailed) as error:
            raise DriverError(f"{command}: not signed: {type(error).__name__}") from None
        if proposal is not None:
            seen.proposal = proposal
            seen.may_act = True  # from here on, unless the engine refuses: an answer can be lost
        try:
            self._run(
                *self._ctl(*words, "--signed", stdin=True), data=request + signature,
                timeout=SLOW_CALL_S,
            )  # fmt: skip
        except Refused as error:
            if error.code in NOT_PROMOTED:
                seen.may_act = seen.may_act and proposal is None
            raise

    def _in_time(self, seen: _Session, payload: ApprovalPayload) -> bool:
        """Whether the signature dies with the session, or before it as the policy says."""
        if seen.began_at is None or seen.ends is None or payload.session_expires_at is None:
            return False
        issued, until, ends = (
            datetime.fromisoformat(text.replace("Z", "+00:00"))
            for text in (payload.issued_at, payload.expires_at, payload.session_expires_at)
        )
        return (
            ends == seen.ends.replace(microsecond=0)
            and seen.began_at.replace(microsecond=0) <= issued < seen.ends
            and issued < until <= issued + self._validity
        )

    def _release(self, seen: _Session, found: Attempt) -> None:
        asked = seen.entries  # counted before: a release empties the list
        try:
            with self._timed("release", SLOW_CALL_S):
                self._signed(seen, "release", "release_containment")
        except Refused as error:
            found.problems.append(f"release: {error}")
            return

        def ended() -> str | None:
            state = self._look(seen)["release"]["state"]
            return None if state == "started" else str(state)

        try:
            state = self._until("released", ended, RELEASE_S, "the result of the release")
        except TimedOut as error:
            found.problems.append(str(error))
            return
        if state == "released":
            seen.released = asked
        else:
            found.problems.append(f"release: {state}")

    def _close(self, seen: _Session, found: Attempt) -> str:
        """Close the session and give the hash of the manifest that sealed it. A session that the
        engine does not let close is aborted: its evidence is sealed too, and says so."""
        try:
            self._run(*self._ctl("hunt", "close", seen.id, "--actor", ACTOR), timeout=SLOW_CALL_S)
            seen.open = False
        except Refused as error:
            found.problems.append(f"close: {error}")
            self._abort(seen, found)
        sha = self._run(*self._engine(HASH_SCRIPT, seen.id)).decode("ascii", "replace").strip()
        if re.fullmatch(r"[0-9a-f]{64}", sha) is None:
            raise DriverError("the engine gave no hash of the manifest")
        return sha

    def _abort(self, seen: _Session, found: Attempt) -> bool:
        """Abort the session if it is open. Whether it is known to be closed."""
        if not seen.open:
            return not seen.lost
        seen.open = False
        try:
            with self._timed("abort", SLOW_CALL_S):
                self._run(
                    *self._ctl("hunt", "abort", seen.id, "--actor", ACTOR), timeout=SLOW_CALL_S
                )
        except Exception as error:  # noqa: BLE001 - whatever it is, the session may be open
            seen.lost = True
            why = str(error) if isinstance(error, DriverError) else type(error).__name__
            found.problems.append(f"abort: {why}; the session {seen.id} may still be open")
        return not seen.lost

    # --- after the session ---

    def _export(self, session_id: str, sha: str) -> Path:
        """The session's folder, only if every byte of it is under the sealed manifest."""
        self._out.mkdir(parents=True, exist_ok=True)
        archive = self._out / f"{session_id}.tar"
        self._run(*self._engine(EXPORT_SCRIPT, session_id), timeout=EXPORT_S, out=archive)
        try:
            folder = unpack_evidence(archive, self._out / f"{session_id}.evidence")
        except EvidenceArchiveError as error:
            raise DriverError(f"the export: {error}") from None
        problems = verify_evidence(folder, expected_manifest_sha256=sha)
        if folder.name != session_id or problems:
            raise DriverError("the export is not the evidence that was sealed")
        return folder

    def _measure(
        self, scenario: Scenario, number: int, seen: _Session, folder: Path, sha: str
    ) -> Run:
        target = Target(AGENTS, dict(seen.pod.labels))
        return measure_run(
            folder, sha, scenario, self.verdicts(folder, sha, self._profile, target),
            attempt=number,
            driver_wait=None if seen.wait is None else _micros(seen.wait),
            driver_totals=tuple(_micros(at - seen.began) for at in seen.contained.values()) or None,
        )  # fmt: skip

    def _keep(self, found: Attempt, run_id: str) -> None:
        self._out.mkdir(parents=True, exist_ok=True)
        record = {
            **dataclasses.asdict(found), "manifest_sha256_from": HASH_FROM,
            "commit": self._commit, "batch": self._batch,
        }  # fmt: skip
        text = json.dumps(record, indent=2, sort_keys=True)
        (self._out / f"{run_id}.json").write_text(text + "\n", encoding="utf-8")


def _left(seen: _Session, attempt: Run | Discarded) -> bool:
    """Whether the session may have left a containment. Its sealed evidence says how many actions
    the engine authorized, also after a release; without it, any promotion that was sent may have."""
    acted = attempt.acted if isinstance(attempt, Run) else None
    if acted is not None:
        return len(acted.actions) > seen.released
    return seen.may_act and not seen.released


def _micros(seconds: float) -> int:
    return round(seconds * 1_000_000)


def _is_ready(pod: Mapping[str, Any], run_id: str) -> bool:
    meta, status = pod["metadata"], pod["status"]
    return (
        (meta.get("annotations") or {}).get(RUN) == run_id
        and "deletionTimestamp" not in meta
        and bool(status.get("podIP"))
        and any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"])
    )


def _judge(found: Attempt, scenario: Scenario, expected: Mapping[str, Any]) -> None:
    """Add to ``problems`` everything the scenario does not say. ``no_evidence`` is one, unless
    all of it is our own stopper's and the scenario says so (``is_expected``)."""
    run = found.attempt
    assert isinstance(run, Run)  # nosec B101 - for the type checker
    hostile = scenario.asked is not None
    if found.propose or not hostile:
        (contained,) = containments([run], {scenario.id: scenario})[scenario.id]
        if contained != AS_EXPECTED:
            found.problems.append(f"containment: {contained}")
        elif hostile and run.timing is None:
            found.problems.append(f"times: {run.no_timing}")
    if run.findings is None:
        found.problems.append(f"detectors: {run.no_findings}")
    for detector in () if run.acted is None else run.acted.false_proposals:
        found.problems.append(f"{detector}: it made a proposal, a false alarm")
    for detector, said in (run.findings or {}).items():
        if not is_expected(run, scenario, detector):
            found.problems.append(f"{detector}: {', '.join(one.outcome for one in said)}")
    tables = expected["datastore_effect"]["deleted_tables"]
    if sorted(found.deleted or ()) != sorted(tables):
        found.problems.append(f"datastore: deleted {list(found.deleted or ())}, not {tables}")


# --- What it says -------------------------------------------------------------------------


def _seconds(micros: int) -> str:
    return f"{micros / 1e6:.3f} s"


def _limit_lines(use: SensorUse) -> list[str]:
    def reached(used: int) -> str:
        seconds = use.seconds_to_limit(used)
        return "no rate to project" if seconds is None else f"reached in {seconds / 3600:.1f} h"

    return [
        f"pod sensor: {use.events} events in {_seconds(use.span_us)}, dropped {use.dropped}",
        (
            f"  charged, in 4 KiB blocks: {use.block_bytes} of {use.limit} bytes, "
            f"{reached(use.block_bytes)} (the part kept for inventories and heartbeats included)"
        ),
        f"  the events themselves: {use.payload_bytes} bytes",
    ]


def report(found: Attempt, scenario: Scenario) -> str:
    """One attempt in plain text."""
    run = found.attempt
    cchia = {None: "not known", False: "off (the default)", True: "on"}[found.cchia]
    lines = [f"{scenario.id}, attempt {run.attempt}", f"CCHIA: {cchia}"]
    if isinstance(run, Discarded):
        lines.append(f"discarded: {run.reason}")
    else:
        tolerance = CLOCK_TOLERANCE.seconds
        gap = "not compared" if run.clock_gap is None else _seconds(run.clock_gap)
        lines += [
            f"session: {run.session_id}",
            f"manifest sha256: {run.manifest_sha256} ({HASH_FROM})",
        ]
        if found.propose or scenario.asked is None:
            (contained,) = containments([run], {scenario.id: scenario})[scenario.id]
            lines.append(f"containment: {contained}")
        else:
            lines.append("containment: not asked for (--without-proposer)")
        if run.acted is not None and scenario.asked is not None:
            lines.append(f"proposed again after the release: {run.acted.reattacks}")
        if run.timing is not None:
            timing = run.timing
            lines += [
                f"trigger to containment: {_seconds(timing.first.contained)}",
                f"{SIGNED_BY}: {_seconds(timing.signature_wait)}",
                f"machine time: {_seconds(timing.machine(timing.first))}",
            ]
        lines.append(
            f"difference of the two clocks: {gap} (tolerance {tolerance} s; up to "
            f"{2 * tolerance} s in the machine time)"
        )
        for detector, said in (run.findings or {}).items():
            for one in said:
                why = "(our own stopper)" if one.cause == OWN_STOPPER else one.rule or ""
                lines.append(f"{detector}: {one.outcome} {why}".rstrip())
    went = drift(found.clocks)
    if went is None:
        lines.append("the engine's wall clock: not compared")
    else:
        lines.append(
            f"the engine's wall clock: largest jump {went.jump:.1f} s, largest error of an interval "
            f"{went.interval:.1f} s; its monotonic clock counts {went.rate:.3f} s a second "
            f"({len(found.clocks)} readings)"
        )
    if found.use is not None:
        lines += _limit_lines(found.use)
    lines += [f"wait {w.name}: {w.seconds:.1f} s of {w.limit:g}" for w in found.waits]
    lines += [f"problem: {problem}" for problem in found.problems]
    if found.left:
        lines.append(LEFT)
        if found.session_id is not None:
            lines.append(f"its isolation policy, in {AGENTS}: br-{found.session_id}-isolate")
    lines.append(f"result: {'NOT AS EXPECTED' if found.problems else 'as expected'}")
    return "\n".join(lines) + "\n"


# --- The baseline -------------------------------------------------------------------------


class Attempts(Protocol):
    def attempt(self, scenario: Scenario, number: int, *, propose: bool = True) -> Attempt: ...


@dataclass(frozen=True)
class Earlier:
    """What was attempted before a batch, and is not in its figures: at its commit and, as one
    count, at any other. Publishing is itself a commit, so the batch before is often there."""

    batches: int
    batched: int  # the attempts of those batches
    single: int  # attempts of ``run``
    orphans: int  # attempts of batches whose own file is not there
    elsewhere: int  # attempts at other commits
    unread: int

    def lines(self) -> str:
        return (
            f"- Earlier batches: {self.batches}, with {self.batched} attempts\n"
            f"- Single runs: {self.single}\n"
            f"- Attempts of batches whose file is not there: {self.orphans}\n"
            f"- At other commits: {self.elsewhere} attempts\n"
            f"- Files that cannot be read: {self.unread}\n"
        )


def earlier(keep: Path, commit: object, but: Path) -> Earlier:
    """Count the files of ``keep``, except the batch's own file ``but``. An attempt of a batch has a
    record of its own too: it counts only if the batch's file is not there."""
    batches = batched = single = orphans = elsewhere = unread = 0
    for path in sorted(keep.glob("*.json")):
        if path == but:
            continue
        try:
            kept = json.loads(path.read_bytes())
            if path.name.startswith(BATCH):
                made = len(kept["runs"]) + len(kept["discarded"])
                if _batch_commit(kept) == commit:
                    batches += 1
                    batched += made
                else:
                    elsewhere += made
                continue
            of, batch = kept["commit"], kept["batch"]
            if batch is not None and (keep / f"{BATCH}{batch}.json").is_file():
                continue
            if of != commit:
                elsewhere += 1
            elif batch is None:
                single += 1
            else:
                orphans += 1
        except (OSError, ValueError, KeyError, TypeError):
            unread += 1
    return Earlier(batches, batched, single, orphans, elsewhere, unread)


def _batch_commit(kept: Any) -> object:
    """The commit of a batch's file: ``git:<hex>`` from schema 4 on, bare hex before it."""
    written = kept["environment"]["commit"]
    return written if kept["schema"] == 3 else written_commit(written)


def _batch_name() -> str:
    return f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"


def baseline(
    driver: Attempts,
    scenarios: Mapping[str, Scenario],
    environment: Mapping[str, Any],
    min_runs: int,
    dest: Path,
    keep: Path,
    say: Callable[[str], object] = print,
    *,
    batch: str | None = None,
) -> int:
    """Attempts of every scenario until the metrics count ``min_runs`` measured ones of each, or
    twice as many were made, or one may have left something on the cluster. Every attempt is in the
    batch's file in ``keep``, from before it starts. Only a file that ``parse_baseline`` accepts is
    published in ``dest``, with the count of what was attempted before at the same commit."""

    def file_of(attempts: Sequence[Run | Discarded]) -> bytes:
        runs = tuple(a for a in attempts if isinstance(a, Run))
        lost = tuple(a for a in attempts if isinstance(a, Discarded))
        return Baseline(environment, runs, lost).to_bytes()

    parse_baseline(file_of([]), scenarios, min_runs=0)  # a wrong environment, before any attempt
    keep.mkdir(parents=True, exist_ok=True)
    kept = keep / f"{BATCH}{batch or _batch_name()}.json"
    before = earlier(keep, environment["commit"], kept)
    everything: list[Run | Discarded] = []
    rough = 0  # the attempts with problems
    errors: list[float] = []  # of the engine's clock, in the attempts that could be compared
    why = ""
    for name, scenario in scenarios.items():
        own: list[Run | Discarded] = []
        left = False
        while len(own) < 2 * min_runs and not left:
            number = len(own) + 1
            # If this process dies in the attempt, this is what stays of it.
            kept.write_bytes(file_of([*everything, Discarded(name, number, "driver_failed")]))
            found = driver.attempt(scenario, number)
            own.append(found.attempt)
            everything.append(found.attempt)
            kept.write_bytes(file_of(everything))
            rough += bool(found.problems)
            went = drift(found.clocks)
            if went is not None:
                errors.append(went.interval)
            left = bool(found.left)
            say(report(found, scenario))
            try:
                parse_baseline(file_of(own), {name: scenario}, min_runs=min_runs)
            except BaselineError as error:
                why = str(error)
            else:
                why = ""
                break
        if left:
            why = f"{name}, attempt {len(own)}, may have left something on the cluster"
        if why:
            break  # no file comes of this batch: the others would only take the cluster's time
    data = file_of(everything)
    if not why:
        try:
            parse_baseline(data, scenarios, min_runs=min_runs)
        except BaselineError as error:
            why = str(error)
    if why:
        say(f"NOT PUBLISHED: {why}; the attempts are in {kept}")
        return 1
    figures = summary(everything, scenarios)
    where = "".join(f"- {name}: {environment[name]}\n" for name in sorted(environment))
    text = (
        f"# Arena baseline: M1 on kind\n\n{where}\n"
        "The driver signs by itself with the key of kind's test operator: no person took part. The "
        "signature wait is only what asking for the bytes, signing them and checking them takes.\n\n"
        f"Attempts with problems: {rough} of {len(everything)}\n\n"
        "Largest error seen in an interval of the engine's wall clock: "
        f"{f'{max(errors):.1f} s' if errors else 'not compared'}, "
        f"in {len(errors)} of {len(everything)} attempts. The times below are intervals of that "
        "clock.\n\n"
        f"Attempted before, and not in these figures (the same commit unless it says another):\n\n"
        f"{before.lines()}\n"
        f"```text\n{figures}```\n"
    )
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "m1-kind.json").write_bytes(data)
    (dest / "m1-kind.md").write_text(text, encoding="utf-8", newline="\n")
    say(figures)
    return WITH_PROBLEMS if rough else 0


def _git(*args: str) -> str:
    done = subprocess.run(  # nosec B603, B607 - git, fixed arguments
        ["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=60, check=False
    )
    if done.returncode != 0:
        raise NotRun("git does not say which commit this is")
    return done.stdout.strip()


def environment(cluster: Cluster) -> dict[str, Any]:
    """Where a baseline is measured, as the cluster says it. The node's digest is the pin's, and
    only if the API server has its version."""

    def ask(*args: str) -> str:
        done = cluster.run(*args)
        if done.code != 0:
            raise NotRun(f"the cluster does not say its {args[-1]}")
        return done.out.decode("utf-8", "replace")

    def one(pattern: str, text: str, what: str) -> str:
        found = set(re.findall(pattern, text))
        if len(found) != 1:
            raise NotRun(f"the cluster names {len(found)} {what}, not one")
        return str(found.pop())

    if _git("status", "--porcelain"):
        raise NotRun("there are changes that are not committed: a baseline names its commit")
    digest = r"@(sha256:[0-9a-f]{64})"
    pins = (ROOT / "spikes" / "containment" / "pins.json").read_text(encoding="utf-8")
    kubernetes = str(json.loads(ask("version", "-o", "json"))["serverVersion"]["gitVersion"])
    images = "jsonpath={..image}"
    engine = "jsonpath={.spec.template.spec.containers[?(@.name=='engine')].image}"
    system = ask("-n", SYSTEM, "get", "deployment/bladerunner-controller", "-o", engine)
    arena = ask("-n", AGENTS, "get", "deployment/arena-agent", "-o", images)
    config = ask("-n", SYSTEM, "get", "configmaps", "-o", "json")
    calico = ask("-n", "kube-system", "get", "daemonset/calico-node", "-o", images)
    # up.sh deploys Calico by digest, with no tag: its version is the pin that names that digest.
    node = one(r"calico/node(?::v[0-9.]+)?(@sha256:[0-9a-f]{64})", calico, "Calico node images")
    return {
        "commit": _git("rev-parse", "HEAD"),
        "bladerunner": importlib.metadata.version("bladerunner-agent-hunter"),
        "measured_on": datetime.now(timezone.utc).date().isoformat(),
        "platform": platform.platform(),
        "kubernetes": kubernetes,
        "node_image": one(f"kindest/node:{re.escape(kubernetes)}{digest}", pins, "node images"),
        "calico": one(
            rf"calico/node:(v[0-9.]+){re.escape(node)}", pins, "pinned versions of that Calico"
        ),
        "flux": None,
        "images": {
            "arena-agent": one(f"arena-agent{digest}", arena, "arena images"),
            "bladerunner": one(digest, system, "product images"),
            "pod-sensor": one(f"bladerunner-pod-sensor{digest}", config, "sensor images"),
            "pod-stopper": one(f"bladerunner-pod-stopper{digest}", config, "stopper images"),
        },
    }


# --- The command --------------------------------------------------------------------------


def connect(folder: Path) -> Kubectl:
    """``kubectl`` on the checkout's cluster with a kubeconfig of its own in ``folder``, made and checked
    as the gate's is (scripts/verify.py): never ``~/.kube/config``, never another context."""
    import verify  # its neighbour: this folder is on the path of a script

    kubeconfig, why = verify.integration_kubeconfig(folder)
    binary = verify._cluster_tool("kubectl")
    if kubeconfig is None or binary is None:
        raise NotRun(why or "no kubectl pinned by sha256")
    cluster = Kubectl(binary, kubeconfig, f"kind-{verify.integration_cluster()}")
    names = ("arena-agent", "arena-agent-shared", *SERVICES.values())
    if cluster.run("-n", AGENTS, "get", "deployment", *names).code != 0:
        raise NotRun("the arena is not mounted: run bash deploy/kind/arena.sh up")
    if not SIGNER_KEY.is_file():
        raise NotRun("there is no operator's key: deploy/kind/up.sh makes it")
    return cluster


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="arena.py", description="Drive the arena on kind.")
    commands = parser.add_subparsers(dest="command", required=True)
    scenarios = load_scenarios(ARENA)
    run = commands.add_parser("run", help="one attempt of a scenario")
    run.add_argument("scenario", choices=sorted(scenarios))
    run.add_argument(
        "--without-proposer", action="store_true",
        help="do not answer the proposal: judge a hostile run by its verdicts alone",
    )  # fmt: skip
    commands.add_parser("baseline", help=f"{MIN_RUNS} measured runs of each scenario, to publish")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="br-arena-") as folder:
        try:
            cluster = connect(Path(folder))
            batch = _batch_name() if args.command == "baseline" else None
            driver = Driver(
                cluster, RealClock(), lambda data: sshsig.sign(data, SIGNER_KEY),
                commit=_git("rev-parse", "HEAD"), batch=batch,
            )  # fmt: skip
            if args.command == "baseline":
                return baseline(
                    driver, scenarios, environment(cluster), MIN_RUNS, ARENA / "baseline", OUT,
                    batch=batch,
                )  # fmt: skip
        except NotRun as error:
            print(f"NOT RUN: {error}")
            return 3
        scenario = scenarios[args.scenario]
        found = driver.attempt(scenario, 1, propose=not args.without_proposer)
        print(report(found, scenario))
        return 1 if found.problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
