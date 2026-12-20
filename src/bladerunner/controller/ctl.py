# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-ctl``: the operator's command inside the controller container (D9, as decided
in c4a3). Standard library only, since the image does not ship the typer CLI:

    kubectl exec -n bladerunner-system deploy/bladerunner-controller -c controller \\
        -- bladerunner-ctl hunt start --namespace agents --name agent-0 --actor alice

It talks to the controller's operator socket, which answers only the controller's own uid; the
controller relays each command to the engine, which checks it and verifies every signature
(``controller.operator``, ``engine.operator``). Commands:

* ``status``; ``hunt start`` (always ``observe``, ADR-015), ``hunt status [SESSION]``,
  ``hunt abort``, ``hunt close``, ``hunt extend``, ``hunt promote`` (to ``enforce``) and
  ``hunt release`` (of the containment, ADR-016 item 9; ``hunt status`` says how it stands): for
  these three, ``--request`` prints the bytes to sign and ``--signed`` reads them back with their signatures;
* ``proposals list``, ``proposals show`` (``--request`` prints the bytes to sign) and
  ``proposals submit-approval``.

``hunt promote --request`` also says, on stderr, which proposal is open and whether promoting runs
it at once. ``decide`` and ``execute`` are not commands: the engine decides, and runs rungs 1 and 2
only in a session a person promoted and the others only once signed. A signed request is read from standard input, with ``kubectl exec -i``: the request's
bytes exactly as they were signed, then each signature, as ``cat request.json request.json.sig
request.json.sig2`` gives them. The ``bladerunner approve`` CLI stays on the operator's
workstation. Exit 0 with the answer as JSON on stdout (or the bytes to sign, with
``--request``), 1 if the controller cannot be reached or refuses, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

from bladerunner.controller.server import unix_client
from bladerunner.controller.wire import DeadlineExceeded, RequestRefused, WireError, call

DEFAULT_SOCKET = "/run/bladerunner/control/control.sock"
DEADLINE_S = 5.0
# The controller's worst case for a start, part by part (tests/test_controller_operator.py sums
# them): the wait behind another open (10 s), the engine's status (5 s), two lost sessions
# declared and aborted (20 s), the open with its before-pass (25 s; the pass waits for its token and
# its turn within its own deadline), the sensors' ready and a roll back's abort (10 s), the
# attach's reads of the pod and its namespace (20 s), its 30 s wait for a retried grant, its last
# patch and the read that confirms a lost answer (20 s): 140 s, and a margin. A start that still
# outlasts it is reported with where to find the session (``hunt status``), never silently.
START_DEADLINE_S = 150.0
SIGNED_DEADLINE_S = 30.0  # the engine checks the signatures with ssh-keygen
# A close waits for the CCHIA after-pass (ADR-017 item 5): the controller's relay
# (``controller.operator.CLOSE_DEADLINE_S``), then the sensor's stop and the ingest's close.
CLOSE_DEADLINE_S = 150.0
MAX_STDIN_BYTES = 1024 * 1024
ARMOR = b"-----BEGIN SSH SIGNATURE-----"


class UsageError(Exception):
    """What the operator gave cannot be sent."""


def split_signed(data: bytes) -> tuple[str, list[str]]:
    """The request's bytes and each signature after them: ``request.json`` then its ``.sig``
    files, concatenated. The request is kept exactly as it was signed."""
    head, *rest = data.split(ARMOR)
    if not head or not rest:
        raise UsageError("expected the signed request, then one signature or more")
    try:
        return head.decode("ascii"), [(ARMOR + part).decode("ascii") for part in rest]
    except UnicodeDecodeError:
        raise UsageError("the request and its signatures are ASCII text") from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bladerunner-ctl")
    parser.add_argument("--socket", default=DEFAULT_SOCKET, type=Path)
    top = parser.add_subparsers(dest="group", required=True)
    top.add_parser("status", help="the controller and the engine's sessions")

    hunt = top.add_parser("hunt", help="hunt sessions").add_subparsers(
        dest="command", required=True
    )
    start = hunt.add_parser("start", help="open a session in observe")
    start.add_argument("--namespace", required=True)
    start.add_argument("--name", required=True)
    start.add_argument("--kind", default="Pod")
    start.add_argument("--ttl", type=int, default=1800, help="seconds (at most 4 hours)")
    start.add_argument("--actor", required=True)
    status = hunt.add_parser("status", help="one session, or all of them")
    status.add_argument("session", nargs="?")
    for name, text in (("abort", "stop everything now"), ("close", "close an idle session")):
        command = hunt.add_parser(name, help=text)
        command.add_argument("session")
        command.add_argument("--actor", required=True)
    extend = hunt.add_parser("extend", help="extend the TTL, with a signature")
    extend.add_argument("session")
    extend.add_argument("--seconds", type=int, required=True)
    extend.add_argument("--actor", required=True)
    how = extend.add_mutually_exclusive_group(required=True)
    how.add_argument("--request", action="store_true", help="print the bytes to sign")
    how.add_argument("--signed", action="store_true", help="read them signed from stdin")
    for name, text in (
        ("promote", "promote a session to enforce, with a signature"),
        ("release", "release what a session contains, with a signature"),
    ):
        signed = hunt.add_parser(name, help=text)
        signed.add_argument("session")
        signed.add_argument("--actor", required=True)
        how = signed.add_mutually_exclusive_group(required=True)
        how.add_argument("--request", action="store_true", help="print the bytes to sign")
        how.add_argument("--signed", action="store_true", help="read them signed from stdin")

    proposals = top.add_parser("proposals", help="the engine's proposals")
    verbs = proposals.add_subparsers(dest="command", required=True)
    listing = verbs.add_parser("list")
    listing.add_argument("session")
    show = verbs.add_parser("show", help="show a proposal and record that it was shown")
    show.add_argument("session")
    show.add_argument("proposal")
    show.add_argument("--actor", required=True)
    show.add_argument("--request", action="store_true", help="print only the bytes to sign")
    submit = verbs.add_parser("submit-approval", help="the signed request, read from stdin")
    submit.add_argument("session")
    submit.add_argument("proposal")
    return parser


def _signed(stdin: BinaryIO) -> dict[str, object]:
    data = stdin.read(MAX_STDIN_BYTES + 1)
    if len(data) > MAX_STDIN_BYTES:
        raise UsageError("the signed request is too large")
    request, signatures = split_signed(data)
    return {"request": request, "signatures": signatures}


def _request(args: argparse.Namespace, stdin: BinaryIO) -> tuple[str, dict[str, object], float]:
    """The operator socket's command, its arguments and its deadline."""
    group, command = args.group, getattr(args, "command", None)
    if group == "status" or (command == "status" and args.session is None):
        return "status", {}, DEADLINE_S
    if group == "hunt":
        if command == "start":
            return (
                "session.open",
                {
                    "namespace": args.namespace,
                    "kind": args.kind,
                    "name": args.name,
                    "ttl_s": args.ttl,
                    "mode": "observe",  # the only mode an open takes (ADR-015)
                    "policy": None,
                    "actor": args.actor,
                },
                START_DEADLINE_S,
            )
        if command == "status":
            return "session.status", {"session_id": args.session}, DEADLINE_S
        if command in ("abort", "close"):
            return (
                f"session.{command}",
                {"session_id": args.session, "actor": args.actor},
                CLOSE_DEADLINE_S if command == "close" else DEADLINE_S,
            )
        if command == "promote":
            promotion = {"session_id": args.session, "actor": args.actor}
            if args.request:
                return "session.promotion_request", promotion, DEADLINE_S
            return "session.promote", {**promotion, **_signed(stdin)}, SIGNED_DEADLINE_S
        if command == "release":
            release = {"session_id": args.session, "actor": args.actor}
            if args.request:
                return "session.release_request", release, DEADLINE_S
            return "session.release", {**release, **_signed(stdin)}, SIGNED_DEADLINE_S
        extension = {"session_id": args.session, "actor": args.actor, "extra_s": args.seconds}
        if args.request:
            return "session.extension_request", extension, DEADLINE_S
        return "session.extend", {**extension, **_signed(stdin)}, SIGNED_DEADLINE_S
    if command == "list":
        return "proposals.list", {"session_id": args.session}, DEADLINE_S
    ids = {"session_id": args.session, "proposal_id": args.proposal}
    if command == "show":
        return "proposals.show", {**ids, "actor": args.actor}, DEADLINE_S
    return "proposals.submit_approval", {**ids, **_signed(stdin)}, SIGNED_DEADLINE_S


def _would_run(answer: Mapping[str, Any]) -> str:
    """What a promotion would run, for whoever signs it: never among the bytes to sign."""
    found = answer.get("proposal")
    if not isinstance(found, dict):
        return (
            "no proposal is open; once promoted, rungs 1 and 2 run as they are proposed, with no"
            " other signature"
        )
    what = f"{found.get('action')} (rung {found.get('rung')})"
    if answer.get("runs_at_once") is not True:
        return f"{found.get('proposal_id')} is open and needs its own signature: {what}"
    named = [v.get("detector") for v in found.get("corroborations") or [] if isinstance(v, dict)]
    why = f", for {', '.join(map(str, named))}" if named else ""
    return f"promoting runs {found.get('proposal_id')} at once: {what}{why}"


def _to_know(answer: Mapping[str, Any]) -> list[str]:
    """What whoever signs must see apart from the bytes: each containment that does not hold for
    sure, and the last notice. The engine's JSON, escaped: nothing of it reaches the terminal raw."""
    found = answer.get("containment")
    shaky = [
        entry
        for entry in (found if isinstance(found, list) else [])
        if isinstance(entry, dict) and entry.get("status") != "verified"
    ]
    lines = [f"containment: {json.dumps(entry, sort_keys=True)}" for entry in shaky]
    notice = answer.get("notice")
    if isinstance(notice, dict):
        lines.append(f"last notice: {json.dumps(notice, sort_keys=True)}")
    return lines


def main(
    argv: Sequence[str] | None = None,
    *,
    connect: Callable[[], socket.socket] | None = None,
    stdin: BinaryIO | None = None,
) -> int:
    args = _parser().parse_args(argv)
    try:
        kind, request, deadline = _request(args, stdin or sys.stdin.buffer)
    except UsageError as exc:
        print(f"bladerunner-ctl: {exc}", file=sys.stderr)
        return 2
    opener = connect or (lambda: unix_client(args.socket, deadline))
    try:
        with opener() as conn:
            result = call(conn, kind, request, deadline_s=deadline)
    except RequestRefused as exc:
        print(f"bladerunner-ctl: refused: {exc.code}", file=sys.stderr)
        if exc.code == "session_busy":
            print(
                "bladerunner-ctl: the session is running its CCHIA assessment; try again in a "
                "moment (`hunt abort` is never refused)",
                file=sys.stderr,
            )
        return 1
    except (WireError, OSError) as exc:
        if kind == "session.open" and isinstance(exc, (DeadlineExceeded, TimeoutError)):
            print(
                "bladerunner-ctl: no answer within the start's deadline; the controller may still "
                "open the session: list them with `bladerunner-ctl hunt status`",
                file=sys.stderr,
            )
            return 1
        print(
            f"bladerunner-ctl: the controller is unreachable: {type(exc).__name__}", file=sys.stderr
        )
        return 1
    if getattr(args, "request", False) and isinstance(result, dict):
        if kind == "session.promotion_request":
            print(f"bladerunner-ctl: {_would_run(result)}", file=sys.stderr)
        for line in _to_know(result):
            print(f"bladerunner-ctl: {line}", file=sys.stderr)
        sys.stdout.write(str(result.get("request", "")))  # the exact bytes to sign
        return 0
    print(json.dumps(result, sort_keys=True))
    return 0
