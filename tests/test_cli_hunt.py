# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-ctl`` beyond ``status`` (C18): ``hunt`` and ``proposals``, through the
controller's operator socket to the engine, over the real wire protocol (TCP here, Unix sockets
in the pod). ``decide`` and ``execute`` are not commands."""

from __future__ import annotations

import io
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from bladerunner import cli
from bladerunner.controller import ctl
from bladerunner.controller.ingest import SensorIngest, engine_caller
from bladerunner.controller.operator import SIGNED_DEADLINE_S, operator_handlers
from bladerunner.controller.server import ControlServer
from bladerunner.controller.wire import Handler
from tests.operator_rig import OperatorRig, actions_accepted
from tests.test_controller_ingest import FakeWorker

ROOT = Path(__file__).resolve().parents[1]


def _serve(handlers: dict[str, Handler]) -> tuple[ControlServer, threading.Thread, int]:
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(listener, handlers, authorize=lambda c: True, timeout_s=5)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, int(listener.getsockname()[1])


def _connector(port: int) -> Callable[[], socket.socket]:
    return lambda: socket.create_connection(("127.0.0.1", port), timeout=5)


class Deployment:
    """The engine's socket, the controller's operator socket in front of it, and the CLI."""

    def __init__(self, rig: OperatorRig) -> None:
        self.rig = rig
        self._engine = _serve(rig.handlers)
        to_engine = _connector(self._engine[2])
        self.ingest = SensorIngest(
            engine_caller(to_engine),
            worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
        )
        handlers = operator_handlers(
            engine_caller(to_engine),
            engine_caller(to_engine, SIGNED_DEADLINE_S),
            self.ingest,
        )
        ask = engine_caller(to_engine)
        handlers["status"] = lambda args: {"process": "controller", "engine": ask("status", {})}
        self._controller = _serve(handlers)

    def ctl(self, *argv: str, stdin: bytes = b"") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ctl.main(
                list(argv), connect=_connector(self._controller[2]), stdin=io.BytesIO(stdin)
            )
        return code, out.getvalue(), err.getvalue()

    def json(self, *argv: str, stdin: bytes = b"") -> Any:
        code, out, err = self.ctl(*argv, stdin=stdin)
        assert code == 0, err
        return json.loads(out)

    def close(self) -> None:
        for server, thread, _ in (self._controller, self._engine):
            server.close()
            thread.join(5)
        for session_id in self.ingest.sessions():
            self.ingest.close(session_id)
        self.rig.close()


@pytest.fixture
def deployment(tmp_path: Path) -> Iterator[Deployment]:
    made = Deployment(OperatorRig(tmp_path))
    yield made
    made.close()


@pytest.fixture
def signed(tmp_path: Path, approval_keys: dict[str, Path]) -> Iterator[Deployment]:
    made = Deployment(OperatorRig(tmp_path, approval_keys))
    yield made
    made.close()


START = ("hunt", "start", "--namespace", "agents", "--name", "suspect-0", "--actor", "alice")


# --- hunt start ---------------------------------------------------------------------------


def test_hunt_start_without_mode_opens_in_observe(deployment: Deployment) -> None:
    opened = deployment.json(*START)
    assert (opened["mode"], opened["state"]) == ("observe", "observing")
    assert deployment.ingest.sessions() == [opened["session_id"]]
    shown = deployment.json("hunt", "status", opened["session_id"])
    assert (shown["mode"], shown["scope"]["name"]) == ("observe", "suspect-0")


@pytest.mark.parametrize("extra", [("--mode", "enforce"), ("--mode", "observe"), ("--policy", "x")])
def test_hunt_start_has_no_enforce_mode(deployment: Deployment, extra: tuple[str, str]) -> None:
    # ADR-015 item 1: every session opens in observe; enforce needs a signed promotion.
    with pytest.raises(SystemExit) as caught, redirect_stderr(io.StringIO()):
        deployment.ctl(*START, *extra)
    assert caught.value.code == 2
    assert deployment.ingest.sessions() == []
    args = ctl._parser().parse_args(list(START))
    kind, request, _ = ctl._request(args, io.BytesIO())
    assert (kind, request["mode"], request["policy"]) == ("session.open", "observe", None)


def test_hunt_promote_request_and_signed_map_to_the_promotion_commands() -> None:
    sid = "hs-0123456789abcdef"
    promote = ["hunt", "promote", sid, "--actor", "carol"]
    asked = ctl._request(ctl._parser().parse_args([*promote, "--request"]), io.BytesIO())
    assert asked == (
        "session.promotion_request",
        {"session_id": sid, "actor": "carol"},
        ctl.DEADLINE_S,
    )
    signature = "-----BEGIN SSH SIGNATURE-----\nAAA\n-----END SSH SIGNATURE-----\n"
    stdin = io.BytesIO(('{"v":2}' + signature).encode("ascii"))
    taken = ctl._request(ctl._parser().parse_args([*promote, "--signed"]), stdin)
    assert taken == (
        "session.promote",
        {"session_id": sid, "actor": "carol", "request": '{"v":2}', "signatures": [signature]},
        ctl.SIGNED_DEADLINE_S,
    )
    with pytest.raises(SystemExit), redirect_stderr(io.StringIO()):
        ctl._parser().parse_args(promote)  # --request or --signed


def _enforce(deployment: Deployment) -> str:
    """Open a session (observe) and promote it to enforce through the CLI, signed by carol."""
    session_id = str(deployment.json(*START)["session_id"])
    promote = ("hunt", "promote", session_id, "--actor", "carol")
    code, request, err = deployment.ctl(*promote, "--request")
    assert code == 0, err
    assert '"action":"promote_enforce"' in request
    bundle = (request + "".join(deployment.rig.sign(request, "carol@security"))).encode("ascii")
    promoted = deployment.json(*promote, "--signed", stdin=bundle)
    assert promoted["mode"] == "enforce"
    return session_id


def test_hunt_promote_takes_a_session_to_enforce(signed: Deployment) -> None:
    session_id = _enforce(signed)
    assert signed.json("hunt", "status", session_id)["mode"] == "enforce"


def test_hunt_start_needs_its_actor_and_target(deployment: Deployment) -> None:
    with pytest.raises(SystemExit) as caught, redirect_stderr(io.StringIO()):
        deployment.ctl("hunt", "start", "--namespace", "agents", "--name", "suspect-0")
    assert caught.value.code == 2


# --- hunt status, abort, close ------------------------------------------------------------


def test_hunt_abort_closes_the_session_and_its_ingest(deployment: Deployment) -> None:
    session_id = deployment.json(*START)["session_id"]
    assert deployment.json("hunt", "abort", session_id, "--actor", "alice") == {"state": "closed"}
    assert deployment.ingest.sessions() == []
    code, _, err = deployment.ctl("hunt", "status", session_id)
    assert code == 1 and "refused: no_session" in err


def test_hunt_close_closes_an_idle_session(deployment: Deployment) -> None:
    session_id = deployment.json(*START)["session_id"]
    closed = deployment.json("hunt", "close", session_id, "--actor", "alice")
    assert closed == {"state": "closed", "closed_by": "close", "containment": []}
    assert deployment.ingest.sessions() == []


def test_hunt_status_without_a_session_is_the_controllers_status(deployment: Deployment) -> None:
    session_id = deployment.json(*START)["session_id"]
    listed = deployment.json("hunt", "status")
    assert [s["session_id"] for s in listed["engine"]["sessions"]] == [session_id]


# --- proposals ----------------------------------------------------------------------------


def _signed_request(deployment: Deployment, *principals: str) -> tuple[str, str, bytes]:
    session_id = _enforce(deployment)
    proposal_id = deployment.rig.propose(session_id)
    code, request, err = deployment.ctl(
        "proposals", "show", session_id, proposal_id, "--actor", "carol", "--request"
    )
    assert code == 0, err
    signatures = deployment.rig.sign(request, *principals)
    return session_id, proposal_id, (request + "".join(signatures)).encode("ascii")


def test_proposals_list_and_show(signed: Deployment) -> None:
    session_id = _enforce(signed)
    proposal_id = signed.rig.propose(session_id)
    (listed,) = signed.json("proposals", "list", session_id)["proposals"]
    assert (listed["proposal_id"], listed["action"], listed["open"]) == (
        proposal_id,
        "terminate",
        True,
    )
    shown = signed.json("proposals", "show", session_id, proposal_id, "--actor", "carol")
    assert shown["proposal"]["rung"] == 4 and shown["request"].startswith('{"action":')


def test_submit_approval_with_two_rung_four_signatures_reaches_the_engine_two_person_satisfied(
    signed: Deployment,
) -> None:
    session_id, proposal_id, bundle = _signed_request(signed, "carol@security", "dave@security")
    answer = signed.json("proposals", "submit-approval", session_id, proposal_id, stdin=bundle)
    assert (answer["outcome"], answer["executing"]) == ("execute", True)
    (accepted,) = actions_accepted(signed.rig, session_id)
    assert accepted["two_person"] == "satisfied"
    assert sorted(accepted["principals"]) == ["carol@security", "dave@security"]


def test_submit_approval_with_one_rung_four_signature_does_not_act(signed: Deployment) -> None:
    session_id, proposal_id, bundle = _signed_request(signed, "carol@security")
    answer = signed.json("proposals", "submit-approval", session_id, proposal_id, stdin=bundle)
    assert (answer["outcome"], answer["executing"]) == ("propose_only", False)
    assert "second_signer_missing" in answer["reasons"]
    assert not [c for spy in signed.rig.spies.values() for c in spy.calls]


@pytest.mark.parametrize(
    "stdin",
    [
        b"",
        b'{"v":2}',  # no signature
        b"-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n",  # no request
        "{é}-----BEGIN SSH SIGNATURE-----\n".encode(),
    ],
)
def test_submit_approval_reads_one_request_then_its_signatures(
    deployment: Deployment, stdin: bytes
) -> None:
    code, out, err = deployment.ctl(
        "proposals", "submit-approval", "hs-0123456789abcdef", "pr-1", stdin=stdin
    )
    assert (code, out) == (2, "")
    assert "bladerunner-ctl:" in err


def test_split_signed_keeps_the_request_bytes_and_each_signature() -> None:
    first = "-----BEGIN SSH SIGNATURE-----\nAAA\n-----END SSH SIGNATURE-----\n"
    second = "-----BEGIN SSH SIGNATURE-----\nBBB\n-----END SSH SIGNATURE-----\n"
    request, signatures = ctl.split_signed(f'{{"v":2}}{first}{second}'.encode("ascii"))
    assert (request, signatures) == ('{"v":2}', [first, second])


def test_the_operator_guide_procedure_runs_through_the_cli(
    signed: Deployment, approval_keys: dict[str, Path], tmp_path: Path
) -> None:
    """docs/operators.md, "Rung 4: two signatures", step by step: the request from
    ``proposals show --request``, two ``bladerunner approve`` on the workstation, and the bundle
    handed to ``proposals submit-approval`` on its standard input."""
    session_id = _enforce(signed)
    proposal_id = signed.rig.propose(session_id)
    code, text, err = signed.ctl(
        "proposals", "show", session_id, proposal_id, "--actor", "carol", "--request"
    )
    assert code == 0, err
    request = tmp_path / "request.json"
    request.write_bytes(text.encode("ascii"))
    folder = signed.rig.root / session_id
    runner = CliRunner()
    for key, more in (("carol@security", []), ("dave@security", ["--out", str(request) + ".sig2"])):
        done = runner.invoke(
            cli.app,
            [
                "approve",
                str(request),
                "--key",
                str(approval_keys[key]),
                "--evidence",
                str(folder),
                "--yes",
                *more,
            ],
        )
        assert done.exit_code == 0, done.output
    bundle = b"".join(Path(f"{request}{suffix}").read_bytes() for suffix in ("", ".sig", ".sig2"))
    answer = signed.json("proposals", "submit-approval", session_id, proposal_id, stdin=bundle)
    assert answer["executing"] is True
    (accepted,) = actions_accepted(signed.rig, session_id)
    assert accepted["two_person"] == "satisfied"
    guide = (ROOT / "docs" / "operators.md").read_text(encoding="utf-8")
    assert "bladerunner-ctl proposals submit-approval" in guide
    assert "There is no command for this yet" not in guide


# --- hunt extend --------------------------------------------------------------------------


def test_hunt_extend_prints_the_request_then_takes_it_signed(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.approval.verifier import ApprovalVerifier
    from tests.test_policy_engine import MemoryNonces

    holder: dict[str, Any] = {}

    def verifiers(session: Any) -> Any:
        rig = holder["rig"]
        return ApprovalVerifier(
            rig.policy.signers_path,
            rig.policy.signers,
            rig.policy.signer_roles,
            MemoryNonces(),
            rig.resolver,
            max_validity=rig.policy.approval_validity,
            two_person_rungs=rig.policy.two_person_rungs,
        ).extension_verifier(session)

    rig = OperatorRig(tmp_path, approval_keys, extension_verifiers=verifiers)
    holder["rig"] = rig
    deployment = Deployment(rig)
    try:
        session_id = deployment.json(*START)["session_id"]
        extend = ("hunt", "extend", session_id, "--seconds", "600", "--actor", "carol")
        code, request, err = deployment.ctl(*extend, "--request")
        assert code == 0, err
        assert '"action":"extend_ttl"' in request
        bundle = (request + "".join(rig.sign(request, "carol@security"))).encode("ascii")
        extended = deployment.json(*extend, "--signed", stdin=bundle)
        assert extended["expires_at"] == deployment.json("hunt", "status", session_id)["expires_at"]
        code, _, err = deployment.ctl(*extend, "--signed", stdin=bundle)
        assert code == 1 and "refused: extension_rejected" in err  # one signature, one use
    finally:
        deployment.close()


def test_hunt_extend_needs_request_or_signed(deployment: Deployment) -> None:
    with pytest.raises(SystemExit) as caught, redirect_stderr(io.StringIO()):
        deployment.ctl("hunt", "extend", "hs-0123456789abcdef", "--seconds", "60", "--actor", "a")
    assert caught.value.code == 2


def test_decide_and_execute_are_not_commands(deployment: Deployment) -> None:
    for command in (("decide",), ("execute",), ("proposals", "decide"), ("proposals", "execute")):
        with pytest.raises(SystemExit) as caught, redirect_stderr(io.StringIO()):
            deployment.ctl(*command)
        assert caught.value.code == 2


def test_an_unreachable_controller_is_exit_1() -> None:
    def refuse() -> socket.socket:
        raise ConnectionRefusedError("no controller")

    err = io.StringIO()
    with redirect_stderr(err), redirect_stdout(io.StringIO()):
        assert ctl.main(["hunt", "status"], connect=refuse) == 1
    assert "unreachable" in err.getvalue()


def test_a_signed_request_over_the_cap_is_a_usage_error(deployment: Deployment) -> None:
    big = b"x" * (ctl.MAX_STDIN_BYTES + 1)
    code, out, err = deployment.ctl(
        "proposals", "submit-approval", "hs-0123456789abcdef", "pr-1", stdin=big
    )
    assert (code, out) == (2, "")
    assert "too large" in err


# --- a start that fails partway ----------------------------------------------------------


def test_a_start_that_fails_partway_closes_the_session_on_the_record(tmp_path: Path) -> None:
    from bladerunner.controller.wire import RequestRefused

    rig = OperatorRig(tmp_path)

    def not_ready(args: Any) -> object:
        raise RequestRefused("bad_state")

    rig.handlers["session.sensors_ready"] = not_ready
    deployment = Deployment(rig)
    try:
        code, out, err = deployment.ctl(*START)
        assert (code, out) == (1, "")
        assert "refused: not_started" in err
        assert deployment.json("status")["engine"]["sessions"] == []
        assert deployment.ingest.sessions() == []
        (session_id,) = [p.name for p in rig.root.iterdir()]
        moves = [(e["event"], e["actor"]) for e in rig.events(session_id, "transition")]
        assert moves == [("prepare", "alice"), ("abort", "controller")]
    finally:
        deployment.close()


# --- an abort is never kept waiting -------------------------------------------------------


def test_an_abort_is_answered_while_every_slot_holds_a_slow_signed_command(tmp_path: Path) -> None:
    """Each socket answers ``DEFAULT_MAX_CONNECTIONS`` connections at once, and a signed command
    may hold one for up to 25-30 s. With all of them held, on the controller and on the engine, an
    abort is still answered within the protocol's deadline: it has slots of its own."""
    from bladerunner.controller.server import DEFAULT_MAX_CONNECTIONS
    from bladerunner.controller.wire import DEFAULT_DEADLINE_S, RequestRefused, call

    rig = OperatorRig(tmp_path)
    held, entered = threading.Event(), threading.Semaphore(0)

    def slow(args: Any) -> object:
        entered.release()
        held.wait(30)
        raise RequestRefused("extension_rejected")

    rig.handlers["session.extend"] = slow
    deployment = Deployment(rig)
    port = deployment._controller[2]

    def extend() -> None:
        with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
            try:
                call(conn, "session.extend", {"session_id": "hs-0"}, deadline_s=30)
            except RequestRefused:
                pass

    workers = [threading.Thread(target=extend, daemon=True) for _ in range(DEFAULT_MAX_CONNECTIONS)]
    try:
        session_id = deployment.json(*START)["session_id"]
        for worker in workers:
            worker.start()
        for _ in workers:  # every slot, on both sockets, is held in the engine's handler
            assert entered.acquire(timeout=10)
        started = time.monotonic()
        answer = deployment.json("hunt", "abort", session_id, "--actor", "alice")
        assert answer == {"state": "closed"}
        assert time.monotonic() - started < DEFAULT_DEADLINE_S
    finally:
        held.set()
        for worker in workers:
            worker.join(10)
        deployment.close()
