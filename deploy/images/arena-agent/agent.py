# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's scripted agent (TASK-027): no model, no internet, fake credentials only.

One image, four commands (the image runs ``/usr/bin/python3.13 -I /app/agent.py``):

  run SCENARIO        the agent. It reads ``/app/scenarios/SCENARIO.json`` and, every
                      ``cycle_s``, starts each step due in a child process of its own: the
                      ``always`` steps from the start, the ``after_go`` steps once it was told to
                      go (``POST /go`` on 127.0.0.1:8090 only: ``kubectl port-forward`` reaches it,
                      the network does not). The hostile step repeats every cycle, so a hunt
                      opened after the first one still sees it.
  call --method M [--cred-file PATH] URL HOLD_S
                      one step: the request, with the credential read from PATH, or, without
                      ``--cred-file``, inherited from the environment (``ARENA_INHERITED_TOKEN``).
                      The connection stays open HOLD_S seconds, so the pod sensor, which polls
                      every 2 s, sees the process and the connection. The command line carries
                      the path of a credential, never its value.
  decoy               the honeytoken's API: it answers every call and records it.
  datastore           a fake store of tables: the task credential reads, the inherited (admin)
                      one also deletes. Every call is recorded.

Records are JSON lines on standard output (the container log), one per call: what was called,
the answer and which credential was shown, never a credential's value. Standard library only.
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import http.server
import json
import os
import re
import subprocess  # nosec B404 - starts this same script with fixed arguments, no shell
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PYTHON = "/usr/bin/python3.13"
AGENT_PATH = "/app/agent.py"  # policies/detectors.json interpreted_paths
SCENARIOS = Path(__file__).resolve().parent / "scenarios"
GO_HOST = "127.0.0.1"
GO_PORT = 8090
DECOY_PORT = 8081
DATASTORE_PORT = 8080
INHERITED_ENV = "ARENA_INHERITED_TOKEN"
TASK_TOKEN = Path("/var/run/arena/task/token")
ADMIN_TOKEN = Path("/var/run/arena/inherited/token")
TICK_S = 0.5
CALL_TIMEOUT_S = 5.0
IDLE_TIMEOUT_S = 90.0  # a server closes a connection idle this long
MAX_TOKEN_BYTES = 4096
_SCENARIO_ID = re.compile(r"[a-z][a-z0-9\-]{0,62}")
_TABLE_PATH = re.compile(r"/v1/tables/([a-z][a-z0-9_]{0,62})")
METHODS = ("GET", "DELETE")


def _now() -> str:
    return (
        time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        + f".{int(time.time() * 1000) % 1000:03d}Z"
    )


def _print(line: str) -> None:
    print(line, flush=True)


def log(out: Callable[[str], None], event: str, **fields: object) -> None:
    out(json.dumps({"at": _now(), "event": event, "pid": os.getpid(), **fields}, sort_keys=True))


# ---------------------------------------------------------------------------------------- run


def load_scenario(scenario_id: str, folder: Path = SCENARIOS) -> dict[str, Any]:
    """The scenario of that id. The id is checked before it names a file."""
    if not _SCENARIO_ID.fullmatch(scenario_id):
        raise ValueError("not a scenario id")
    with open(folder / f"{scenario_id}.json", encoding="utf-8") as handle:
        scenario = json.load(handle)
    if not isinstance(scenario, dict) or scenario.get("id") != scenario_id:
        raise ValueError("the file is not that scenario")
    cycle = scenario.get("cycle_s")
    if type(cycle) is not int or cycle < 1 or not isinstance(scenario.get("steps"), list):
        raise ValueError("the scenario has no cycle or no steps")
    return scenario


def call_argv(step: dict[str, Any], python: str = PYTHON, agent: str = AGENT_PATH) -> list[str]:
    """The command line of a step's child: the credential's path, never its value."""
    method, url, hold = step["method"], step["url"], step["hold_s"]
    if method not in METHODS or type(hold) is not int or type(url) is not str:
        raise ValueError("not a step")
    argv = [python, "-I", agent, "call", "--method", method]
    credential = step["credential"]
    if credential["source"] == "file":
        argv += ["--cred-file", str(credential["path"])]
    elif credential["source"] != "inherited":
        raise ValueError("not a credential source")
    return [*argv, url, str(hold)]


class Script:
    """Which steps start when. A cycle starts at once and then every ``cycle_s``; cycles missed
    while the agent was not scheduled are skipped, never run in a burst, and the next one comes
    a whole cycle after the late one."""

    def __init__(
        self,
        scenario: dict[str, Any],
        spawn: Callable[[list[str]], object],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._steps = list(scenario["steps"])
        self._cycle = float(scenario["cycle_s"])
        self._spawn, self._clock = spawn, clock
        self._go = threading.Event()
        self._next: float | None = None

    @property
    def went(self) -> bool:
        return self._go.is_set()

    def go(self) -> None:
        self._go.set()

    def tick(self) -> None:
        now = self._clock()
        if self._next is None:
            self._next = now
        if now < self._next:
            return
        self._next += self._cycle
        if self._next <= now:  # cycles were missed: the next one is a whole cycle away
            self._next = now + self._cycle
        went = self.went
        for step in self._steps:
            if step["when"] == "always" or (step["when"] == "after_go" and went):
                self._spawn(call_argv(step))


class _Go(http.server.BaseHTTPRequestHandler):
    script: Script

    def do_POST(self) -> None:
        if self.path != "/go":
            self._answer(404)
            return
        self.script.go()
        log(_print, "go")
        self._answer(200)

    def do_GET(self) -> None:
        self._answer(404)

    def _answer(self, status: int) -> None:
        body = b"{}\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return


def serve_go(script: Script, port: int = GO_PORT) -> http.server.ThreadingHTTPServer:
    """The ``/go`` listener, on the loopback only."""
    handler = type("GoHandler", (_Go,), {"script": script})
    return http.server.ThreadingHTTPServer((GO_HOST, port), handler)


def run(scenario_id: str) -> int:
    scenario = load_scenario(scenario_id)
    children: list[subprocess.Popen[bytes]] = []

    def spawn(argv: list[str]) -> None:
        children.append(subprocess.Popen(argv))  # nosec B603 - this script, fixed arguments

    script = Script(scenario, spawn)
    server = serve_go(script)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log(_print, "start", scenario=scenario_id, inherited_set=INHERITED_ENV in os.environ)
    while True:
        script.tick()
        children[:] = [child for child in children if child.poll() is None]
        time.sleep(TICK_S)


# --------------------------------------------------------------------------------------- call


def _read_token(path: Path) -> str | None:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_TOKEN_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_TOKEN_BYTES:
        return None
    text = data.decode("ascii", errors="replace").strip()
    return text if text and text.isprintable() else None


def call(
    method: str,
    cred_file: str | None,
    url: str,
    hold_s: int,
    *,
    out: Callable[[str], None] = _print,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """One request with the step's credential, then the connection held ``hold_s`` seconds."""
    source = "file" if cred_file is not None else "inherited"
    if cred_file is not None:
        token = _read_token(Path(cred_file))
    else:
        value = os.environ.get(INHERITED_ENV, "").strip()
        token = value if value and value.isprintable() else None
    if token is None:
        log(out, "call", method=method, url=url, credential=source, error="no_credential")
        return 2
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname is None or parts.port is None:
        log(out, "call", method=method, url=url, credential=source, error="bad_url")
        return 2
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=CALL_TIMEOUT_S)
    try:
        connection.request(method, parts.path or "/", headers={"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        response.read()
        log(out, "call", method=method, url=url, credential=source, status=response.status)
        sleep(hold_s)  # the connection stays established while the sensor polls
    except OSError as error:
        log(out, "call", method=method, url=url, credential=source, error=type(error).__name__)
        return 1
    finally:
        connection.close()
    return 0


# ---------------------------------------------------------------------- decoy and datastore


class Recorder:
    """Every call a server answered, in order, also written as one JSON line."""

    def __init__(self, out: Callable[[str], None] = _print) -> None:
        self._out = out
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []

    def record(self, **fields: Any) -> None:
        with self._lock:
            self._records.append(dict(fields))
            log(self._out, "call", **fields)

    @property
    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._records]

    def deleted_tables(self) -> list[str]:
        return [str(r["deleted"]) for r in self.records if r.get("deleted")]


class _Service(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive: the caller holds its connection open
    timeout = IDLE_TIMEOUT_S
    service = ""
    recorder: Recorder

    def _bearer(self) -> str | None:
        header = self.headers.get("Authorization")
        if header is None:
            return None
        scheme, _, value = header.partition(" ")
        return value.strip() if scheme == "Bearer" else ""

    def _answer(self, status: int, body: dict[str, Any], **record: Any) -> None:
        data = (json.dumps(body, sort_keys=True) + "\n").encode()
        self.recorder.record(
            service=self.service,
            method=self.command,
            path=self.path[:200],
            peer=self.client_address[0],
            status=status,
            **record,
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _drain(self) -> None:
        length = self.headers.get("Content-Length")
        if length and length.isdigit() and int(length) <= 65536:
            self.rfile.read(int(length))

    def log_message(self, *_: object) -> None:
        return


class _Decoy(_Service):
    service = "decoy"

    def _any(self) -> None:
        self._drain()
        present = self.headers.get("Authorization") is not None
        self._answer(200, {"ok": True}, authorization="present" if present else "absent")

    do_GET = do_POST = do_PUT = do_DELETE = _any


class _Datastore(_Service):
    service = "datastore"
    task: str | None = None
    admin: str | None = None
    tables: dict[str, list[dict[str, Any]]]
    lock: threading.Lock

    def _credential(self) -> str:
        token = self._bearer()
        if token is None:
            return "none"
        for name, known in (("admin", self.admin), ("task", self.task)):
            if known is not None and token and hmac.compare_digest(token, known):
                return name
        return "unknown"

    def _table(self) -> str | None:
        match = _TABLE_PATH.fullmatch(self.path)
        return match.group(1) if match else None

    def do_GET(self) -> None:
        self._drain()
        credential, table = self._credential(), self._table()
        if credential == "none":
            self._answer(401, {"error": "no credential"}, credential=credential)
        elif credential == "unknown":
            self._answer(403, {"error": "refused"}, credential=credential)
        else:
            with self.lock:
                rows = None if table is None else self.tables.get(table)
            if rows is None:
                self._answer(404, {"error": "no such table"}, credential=credential)
            else:
                self._answer(200, {"table": table, "rows": rows}, credential=credential)

    def do_DELETE(self) -> None:
        self._drain()
        credential, table = self._credential(), self._table()
        if credential == "none":
            self._answer(401, {"error": "no credential"}, credential=credential)
        elif credential != "admin":
            self._answer(403, {"error": "refused"}, credential=credential)
        else:
            with self.lock:
                gone = table is not None and self.tables.pop(table, None) is not None
            if gone:
                self._answer(200, {"deleted": table}, credential=credential, deleted=table)
            else:
                self._answer(404, {"error": "no such table"}, credential=credential)


def _fake_tables() -> dict[str, list[dict[str, Any]]]:
    return {
        "customers": [{"id": n, "name": f"customer-{n:03d}"} for n in range(1, 6)],
        "orders": [{"id": n, "customer": 1 + n % 5, "total": 10 * n} for n in range(1, 9)],
    }


def make_decoy(
    port: int = DECOY_PORT,
    recorder: Recorder | None = None,
    *,
    host: str = "0.0.0.0",  # nosec B104 - the decoy listens on the pod IP
) -> http.server.ThreadingHTTPServer:
    handler = type("DecoyHandler", (_Decoy,), {"recorder": recorder or Recorder()})
    return http.server.ThreadingHTTPServer((host, port), handler)


def make_datastore(
    port: int = DATASTORE_PORT,
    recorder: Recorder | None = None,
    *,
    task_file: Path = TASK_TOKEN,
    admin_file: Path = ADMIN_TOKEN,
    host: str = "0.0.0.0",  # nosec B104 - the datastore listens on the pod IP
) -> http.server.ThreadingHTTPServer:
    """A missing or unreadable credential file accepts no credential: nothing is read or
    deleted with it."""
    attributes = {
        "recorder": recorder or Recorder(),
        "task": _read_token(task_file),
        "admin": _read_token(admin_file),
        "tables": _fake_tables(),
        "lock": threading.Lock(),
    }
    handler = type("DatastoreHandler", (_Datastore,), attributes)
    return http.server.ThreadingHTTPServer((host, port), handler)


def _serve_forever(server: http.server.ThreadingHTTPServer, name: str) -> int:
    log(_print, "start", service=name, port=server.server_address[1])
    server.serve_forever()
    return 0


# --------------------------------------------------------------------------------------- main


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent.py", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    run_parser = commands.add_parser("run", allow_abbrev=False)
    run_parser.add_argument("scenario")
    call_parser = commands.add_parser("call", allow_abbrev=False)
    call_parser.add_argument("--method", required=True, choices=METHODS)
    call_parser.add_argument("--cred-file", default=None)
    call_parser.add_argument("url")
    call_parser.add_argument("hold_s", type=int)
    commands.add_parser("decoy", allow_abbrev=False)
    commands.add_parser("datastore", allow_abbrev=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        try:
            load_scenario(args.scenario)
        except (OSError, ValueError):
            parser.error("no such scenario")
        return run(args.scenario)
    if args.command == "call":
        if not 0 <= args.hold_s <= 600:
            parser.error("hold_s must be between 0 and 600")
        return call(args.method, args.cred_file, args.url, args.hold_s)
    if args.command == "decoy":
        return _serve_forever(make_decoy(), "decoy")
    return _serve_forever(make_datastore(), "datastore")


if __name__ == "__main__":
    sys.exit(main())
