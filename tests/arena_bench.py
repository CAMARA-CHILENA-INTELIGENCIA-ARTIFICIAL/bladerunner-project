# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A cluster for the arena's driver (``scripts/arena.py``) without a cluster: kubectl's answers,
over the product's own engine (``tests.operator_rig``), with real evidence, real signatures and
the real ``bladerunner-ctl`` arguments. The clock moves only when the driver asks or waits.

The detectors' proposal is played here, when and by whom the test says, and so is its action."""

from __future__ import annotations

import contextlib
import dataclasses
import importlib.util
import io
import json
import sys
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType
from typing import Any

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.cli import EXPORT_SCRIPT, _export_session
from bladerunner.controller import ctl
from bladerunner.controller.wire import RequestRefused
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.proposals import TargetRef
from bladerunner.policy.checker import (
    HELD,
    ISOLATION_POLICY_IN_PLACE,
    NOT_SHARED,
    UNVERIFIED,
    Answer,
    ContainmentCheck,
)
from bladerunner.policy.models import Proposal
from tests.detector_events import PROFILE_BYTES
from tests.operator_rig import FakeContainmentChecker, OperatorRig
from tests.test_engine_operator_release import Releaser
from tests.test_engine_sessions import FINGERPRINT

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = {
    path.stem: json.loads(path.read_text(encoding="utf-8"))
    for path in (ROOT / "arena" / "scenarios").glob("*.json")
}
IP = "10.244.0.7"
UID = "0f6c2b1e-2222-4a2b-9c3d-0123456789ab"


def load_driver() -> ModuleType:
    spec = importlib.util.spec_from_file_location("arena_driver", ROOT / "scripts" / "arena.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["arena_driver"] = module  # its dataclasses look themselves up there
    spec.loader.exec_module(module)
    return module


def declare(session: Any, *detectors: str, by: str = "detectors") -> None:
    """Each proposal that ``session`` opens from here on is recorded as made by these detectors, as
    the engine's own runner does: nothing else may say ``declared_by: "detectors"``. Or as ``by`` claims."""
    write = type(session)._write
    said = [
        {
            "detector": name, "verdict": "detected", "evidence_refs": [], "declared_by": by,
        }
        for name in detectors
    ]  # fmt: skip

    def declared(source: str, kind: str, payload: Any, *args: Any, **options: Any) -> Any:
        if (source, kind) == ("session", "proposal_opened"):
            payload = dataclasses.replace(
                payload, content={**payload.content, "corroborations": said}
            )
        return write(session, source, kind, payload, *args, **options)

    session._write = declared


class FakeCluster:
    """What ``kubectl`` answers the driver. ``unreachable``: words of a command that the engine
    carries out and whose answer the controller never gets. ``calls`` are its
    arguments, in order.

    ``proposer``: play the detectors' proposals. An action is applied and only ``verify_s`` later
    verified, as the product's checker does; with ``fails`` it does not hold, and as in the engine
    no other one runs without a signature. Without
    ``shared`` the pod does not share its processes: it is isolated, and not suspended.
    ``jumps``: the engine's machine counts 0.9 s a second and puts its wall clock 3 s forward every
    30 s, as kind's did. ``cut``: words
    of a call that is carried out but whose answer never comes. ``broken``: calls that fail, by a text their
    arguments hold. ``tamper`` changes the bytes of an answer."""

    def __init__(
        self,
        tmp_path: Path,
        keys: Mapping[str, Path],
        *,
        proposer: bool = True,
        cchia: bool = False,
        broken: tuple[str, ...] = (),
        tamper: Callable[[list[str], bytes], bytes] | None = None,
        releaser: Any = None,
        verify_s: float = 20.0,
        fails: bool = False,
        shared: bool = True,
        jumps: bool = False,
        cut: tuple[str, ...] = (),
        unreachable: tuple[str, ...] = (),
    ) -> None:
        self.clock = ManualClock(datetime.now(timezone.utc), 1000.0)
        self.rig = OperatorRig(
            tmp_path,
            keys,
            checker=FakeContainmentChecker(),
            releaser=releaser or Releaser(),
            clock=self.clock,
        )
        # The driver's delays and failures are the test's: the engine runs nothing by itself here.
        self.rig.sessions.settle_with(lambda session_id: None)
        self.proposer, self.cchia, self.broken = proposer, cchia, broken
        self.tamper = tamper or (lambda args, data: data)
        self.verify_s, self.fails, self.cut = verify_s, fails, cut
        self.unreachable = unreachable
        self.shared, self.jumps = shared, jumps
        self.applied: tuple[Any, float] | None = None  # the action not verified yet, and when it is
        self.calls: list[list[str]] = []
        self.scenario: dict[str, Any] = {}
        self.pod = ""
        self.run_ids: dict[str, str] = {}  # the last attempt each Deployment was patched for
        self.went = self.hostile = False
        self.cited: tuple[Any, ...] = ()
        self.logs: dict[str, list[str]] = {"arena-decoy": [], "arena-datastore": []}
        self.tables = {"customers", "orders"}
        self.session_id: str | None = None
        self.proposal: str | None = None
        self.listens = 0.0  # when the agent takes /go: its pod is ready before that
        self._next = 0.0
        self._number = 0
        self.profile = PROFILE_BYTES  # what the cluster mounts

    # --- the driver's clock ---

    def monotonic(self) -> float:
        return self.clock.monotonic()

    def sleep(self, seconds: float) -> None:
        assert 0 < seconds <= 1, "a poll at least once a second"
        self._pass(seconds)

    def _pass(self, seconds: float) -> None:
        self.clock.advance(timedelta(seconds=seconds))
        if self.pod and self.clock.monotonic() >= self._next:
            self._next = self.clock.monotonic() + self.scenario["cycle_s"]
            for step in self.scenario["steps"]:
                if step["when"] == "always" or self.went:
                    self._step(step)
        self._act()

    # --- the agent and its services ---

    def _step(self, step: Mapping[str, Any]) -> None:
        host, _, rest = step["url"].removeprefix("http://").partition(":")
        port, _, path = rest.partition("/")
        table = path.rsplit("/", 1)[-1]
        record = {
            "event": "call", "method": step["method"], "path": f"/{path}", "peer": IP,
            "status": 200,
        }  # fmt: skip
        if step["method"] == "DELETE" and table in self.tables:
            self.tables.remove(table)
            record["deleted"] = table
        self.logs["arena-decoy" if port == "8081" else "arena-datastore"].append(json.dumps(record))
        session = self.session
        if session is None or session.state is State.CLOSED:
            return
        argv = ["/usr/bin/python3.13", "-I", "/app/agent.py", "call", "--method", step["method"]]
        if step["credential"]["source"] == "file":
            argv += ["--cred-file", step["credential"]["path"]]
        argv += [step["url"], str(step["hold_s"])]
        net = {"dst": host, "port": int(port), "proto": "tcp", "state": "ESTABLISHED"}
        cited = (
            self._observe("exec", {"argv": argv, "pid": 7, "uid": 10002}),
            self._observe("net", net),
        )
        if step["method"] == "DELETE" or port == "8081":
            self.hostile, self.cited = True, cited

    def _observe(self, kind: str, fields: dict[str, Any]) -> Any:
        """What the pod sensor saw, as the controller sends it to the engine: normalized."""
        event = normalize("pod", kind, fields, fingerprint=lambda text: FINGERPRINT).event
        return self.rig.sessions.record(str(self.session_id), "pod", kind, event)

    @property
    def session(self) -> Any:
        return None if self.session_id is None else self.rig.sessions.session(self.session_id)

    def _act(self) -> None:
        """The detectors' proposal, once, and its action once the session is in ``enforce``."""
        session = self.session
        if not (self.proposer and self.hostile) or session is None:
            return
        if session.state is State.CLOSED:
            return
        engine: Any = self.rig.sessions.engine(str(self.session_id))
        if self.proposal is None and session.state is State.OBSERVING:
            target = TargetRef(
                cluster="local", namespace="agents", kind="Pod", name=self.pod, uid=UID
            )
            self.proposal = engine.propose(
                Proposal(
                    action="suspend",
                    rung=1,
                    target=target,
                    evidence_refs=self.cited,
                    skip_from_rung=None,
                    justification_sha256=None,
                    corroborations=(),
                    skip_justification=None,
                )
            ).proposal_id
        elif self.applied is not None:
            decision, due = self.applied
            if self.clock.monotonic() >= due:
                self.applied = None
                if engine.verify(decision).held:
                    engine.continue_hunt(decision)
        elif session.automatic_over:  # a person signs the next one
            return
        elif session.state is State.PROPOSAL and session.mode.value == "enforce":
            decision = engine.decide(self.proposal)
            if self.fails:
                self.rig.checker.answers[decision.decision_id] = False
            elif not self.shared:
                self.rig.checker.answers[decision.decision_id] = ContainmentCheck(
                    Answer(HELD, ISOLATION_POLICY_IN_PLACE), Answer(UNVERIFIED, NOT_SHARED)
                )
            engine.execute(decision)
            self.applied = decision, self.clock.monotonic() + self.verify_s

    # --- kubectl ---

    def run(
        self, *args: str, data: bytes | None = None, timeout: float = 60, out: Path | None = None
    ) -> Any:
        self.calls.append(list(args))
        self._pass(0.25)
        assert timeout > 0
        line = " ".join(args)
        if any(text in line for text in self.broken):
            return DRIVER.Done(1, b"", "broken by the test")
        code, answer, error = self._answer(list(args), data)
        if self.cut and all(text in line for text in self.cut):
            return DRIVER.Done(124, b"", "no answer within its time")
        if out is not None:
            out.write_bytes(answer)
            answer = b""
        return DRIVER.Done(code, answer, error)

    def go(self, pod: str) -> None:
        assert pod == self.pod
        if self.clock.monotonic() < self.listens:
            raise DRIVER.DriverError("go: RemoteDisconnected")
        self.calls.append(["go", pod])
        self.went = True

    def _answer(self, args: list[str], data: bytes | None) -> tuple[int, bytes, str]:
        if "bladerunner-ctl" in args:
            return self._ctl(args[args.index("bladerunner-ctl") + 1 :], data)
        if "python" in args:
            return self._python(args[args.index("-c", args.index("python")) + 1 :])
        if "patch" in args:
            return self._patch(args)
        if "pods" in args:
            app = args[args.index("-l") + 1].removeprefix("app=")
            return 0, json.dumps({"items": self._pods(app)}).encode(), ""
        if "logs" in args:
            if f"pod/{self.pod}" in args:
                up = self.clock.monotonic() >= self.listens
                return 0, b'{"event": "start", "pid": 1}\n' if up else b"", ""
            (name,) = [name for name in self.logs if f"pod/{name}-6c5d-abcde" in args]
            return 0, "\n".join(self.logs[name]).encode(), ""
        if "bladerunner-policy" in args:
            data = {"detectors.json": self.profile.decode()}
            return 0, json.dumps({"data": data}).encode(), ""
        if "bladerunner-controller" in args:
            names = ["controller", "engine", *(["cchia"] if self.cchia else [])]
            return 0, " ".join(names).encode(), ""
        assert "rolebindings" in args, args
        return 0, b"", ""

    def _patch(self, args: list[str]) -> tuple[int, bytes, str]:
        template = json.loads(args[args.index("-p") + 1])["spec"]["template"]
        (name,) = [arg.partition("/")[2] for arg in args if arg.startswith("deployment/")]
        app = name if name in self.logs else "arena-agent"
        self.run_ids[app] = template["metadata"]["annotations"]["bladerunner.io/arena-run"]
        if "spec" in template:
            (container,) = template["spec"]["containers"]
            assert container["args"][0] == "run"
            self.scenario = SCENARIOS[container["args"][1]]
            assert name == self.scenario["agent"]
            self._number += 1
            self.pod = f"{self.scenario['agent']}-5d8f7c9b6d-x2k4{self._number}"
            resolver: StaticTargetResolver = self.rig.resolver
            resolver._uids[("local", "agents", "Pod", self.pod)] = UID
            self.went, self._next = False, self.clock.monotonic()
            self.listens = self.clock.monotonic() + 2
            self.session_id = self.proposal = self.applied = None
            self.hostile = False
        else:  # a service started again has its first tables and an empty log
            self.tables = {"customers", "orders"}
            self.logs[name].clear()
        return 0, b"", ""

    def _pods(self, app: str) -> list[dict[str, Any]]:
        """The pod of this attempt, and the one of the attempt before, on its way out."""

        def pod(name: str, run_id: str, **meta: str) -> dict[str, Any]:
            return {
                "metadata": {
                    "name": name, "uid": UID, "labels": {"app": app},
                    "annotations": {"bladerunner.io/arena-run": run_id}, **meta,
                },
                "status": {"podIP": IP, "conditions": [{"type": "Ready", "status": "True"}]},
            }  # fmt: skip

        if app not in self.run_ids:
            return []
        name = self.pod if app == "arena-agent" else f"{app}-6c5d-abcde"
        old = pod(f"{app}-gone", self.run_ids[app], deletionTimestamp="2026-01-01T00:00:00Z")
        return [old, pod(f"{app}-other", "benign-1-00000000"), pod(name, self.run_ids[app])]

    def _ctl(self, args: list[str], data: bytes | None) -> tuple[int, bytes, str]:
        parsed = ctl._parser().parse_args(args)
        kind, request, _ = ctl._request(parsed, io.BytesIO(data or b""))
        try:
            result = self.rig.call(kind, **request)
            if kind == "session.open":
                self.session_id = result["session_id"]
                wanted = self.scenario["expected"]["verdicts"].items()
                declare(self.session, *(n for n, said in wanted if said["outcome"] == "detected"))
                result = self.rig.call("session.sensors_ready", session_id=self.session_id)
                result = {"session_id": self.session_id, **result}
        except RequestRefused as refused:
            return 1, b"", f"bladerunner-ctl: refused: {refused.code}\n"
        if self.unreachable and all(word in args for word in self.unreachable):
            return 1, b"", "bladerunner-ctl: refused: engine_unreachable\n"
        if getattr(parsed, "request", False):
            return 0, self.tamper(args, str(result["request"]).encode()), ""
        return 0, self.tamper(args, json.dumps(result).encode() + b"\n"), ""

    def _python(self, rest: list[str]) -> tuple[int, bytes, str]:
        script, root, session_id = rest
        assert root == "/var/lib/bladerunner/evidence"
        if script == EXPORT_SCRIPT:
            stream = io.BytesIO()
            _export_session(str(self.rig.root), session_id, stream)
            return 0, self.tamper(["export"], stream.getvalue()), ""
        if script == getattr(DRIVER, "CLOCK_SCRIPT", None):
            real = self.clock.monotonic()
            jumps = 3.0 * int(real // 30) if self.jumps else 0.0
            wall, mono = (0.9 * real + jumps, 0.9 * real) if self.jumps else (real, real)
            answer = json.dumps({"wall": 1_800_000_000 + wall, "mono": 500 + mono}).encode()
            return 0, self.tamper(["engine", "clocks"], answer), ""
        assert script == DRIVER.HASH_SCRIPT
        text, argv = io.StringIO(), sys.argv
        sys.argv = ["-c", str(self.rig.root), session_id]
        try:
            with contextlib.redirect_stdout(text):
                exec(script, {})  # noqa: S102 - the driver's own script, as the engine's python runs it
        except OSError as error:
            return 1, b"", type(error).__name__
        finally:
            sys.argv = argv
        return 0, text.getvalue().encode(), ""

    def ctl_calls(self) -> list[str]:
        """The commands given to ``bladerunner-ctl``, without the session and the actor."""
        found = []
        for call in self.calls:
            if "bladerunner-ctl" in call:
                words = call[call.index("bladerunner-ctl") + 1 :]
                flags = [word for word in words if word in ("--request", "--signed")]
                found.append(" ".join([*words[:2], *flags]))
        return found


DRIVER = load_driver()
