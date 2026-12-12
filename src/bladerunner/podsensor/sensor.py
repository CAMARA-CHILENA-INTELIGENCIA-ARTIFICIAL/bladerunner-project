# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor (TASK-014, ADR-014 5): the program of the ephemeral container ``br-sensor-<sid>``.

It shares the target container's process namespace and reads ``/proc``: for each process its
argv (``cmdline``) and uid (``status``), and the TCP sockets of ``/proc/net/tcp`` and ``tcp6``.
It never reads a process's environment, executable link, working folder, open files or memory.
It does not see file events: it says so ("file events: no evidence"), it does not report "clean".

It writes one JSON object per line on stdout, ASCII only, each line at most ``MAX_LINE_BYTES``,
with a rising sequence number and a heartbeat; the controller reads that stream as hostile data
(``pods/log``). Each argv is bounded (``MAX_ARGV_ITEMS`` items of ``MAX_ARG_CHARS``) and the value
after a flag whose name looks sensitive is omitted; the controller redacts again before storing.

It takes no argument and no environment (the admission policy forbids both): it stops by itself
``LIFETIME_S`` after it starts, the longest a hunt session can last. The controller knows the
session from the container's name. With a service account token mounted it stops at once with a
declared status: a sensor must hold no credential. Standard library only, no network, no
subprocess, no ``bladerunner`` import: the sensor image copies this file alone.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

INTERVAL_S = 2.0
HEARTBEAT_S = 30.0
LIFETIME_S = 4 * 3600
MAX_LINE_BYTES = 64 * 1024
MAX_ARGV_ITEMS = 256
MAX_ARG_CHARS = 4096
MAX_PROCS_PER_SCAN = 4096
MAX_SEEN = 65536
OMITTED = "[omitted]"
TRUNCATED = "[truncated]"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TOKEN_PRESENT = 3
EXIT_NO_PROC = 4

_SENSITIVE = re.compile(r"pass|secret|token|key|credential|auth|cookie|session", re.IGNORECASE)
_TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


class _Emitter:
    def __init__(self, out: TextIO, clock: Callable[[], float]) -> None:
        self._out = out
        self._clock = clock
        self._seq = 0

    def emit(self, source: str, kind: str, data: dict[str, Any]) -> None:
        self._seq += 1
        event = {
            "seq": self._seq,
            "ts": self._clock(),
            "source": source,
            "kind": kind,
            "data": data,
        }
        line = json.dumps(event, ensure_ascii=True, separators=(",", ":"))
        argv = data.get("argv")
        while len(line) > MAX_LINE_BYTES and isinstance(argv, list) and argv:
            del argv[len(argv) // 2 :]
            data["truncated"] = True
            line = json.dumps(event, ensure_ascii=True, separators=(",", ":"))
        self._out.write(line + "\n")
        self._out.flush()

    def status(self, status: str, reason: str) -> None:
        self.emit("sensors", "sensor_status", {"sensor": "pod", "status": status, "reason": reason})


def _bounded_argv(raw: bytes) -> tuple[list[str], bool]:
    items = raw.rstrip(b"\0").split(b"\0")
    truncated = len(items) > MAX_ARGV_ITEMS
    argv: list[str] = []
    omit_next = False
    for item in items[:MAX_ARGV_ITEMS]:
        text = item.decode("utf-8", errors="backslashreplace")
        if len(text) > MAX_ARG_CHARS:
            text = text[:MAX_ARG_CHARS] + TRUNCATED
            truncated = True
        if omit_next:
            argv.append(OMITTED)
            omit_next = False
            continue
        if text.startswith("-"):
            name, sep, _ = text.partition("=")
            if _SENSITIVE.search(name):
                if sep:
                    text = name + "=" + OMITTED
                else:
                    omit_next = True
        argv.append(text)
    return argv, truncated


def _read_status_uid(folder: Path) -> int:
    for line in (folder / "status").read_text(encoding="ascii", errors="replace").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    raise ValueError("no Uid line")


def _processes(proc: Path, own: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    folders = sorted((p for p in proc.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    for folder in folders[:MAX_PROCS_PER_SCAN]:
        if folder.name == own:
            continue
        try:
            raw = (folder / "cmdline").read_bytes()
            uid = _read_status_uid(folder)
        except (OSError, ValueError, IndexError):
            continue  # gone between the listing and the read, or unreadable: nothing to report
        if not raw:
            continue  # a kernel thread or a zombie
        argv, truncated = _bounded_argv(raw)
        data: dict[str, Any] = {"argv": argv, "pid": int(folder.name), "uid": uid}
        if truncated:
            data["truncated"] = True
        found.append(data)
    return found


def _address(hex_addr: str) -> str:
    packed = bytes.fromhex(hex_addr)
    if len(packed) == 4:
        return str(ipaddress.IPv4Address(packed[::-1]))
    words = b"".join(packed[i : i + 4][::-1] for i in range(0, len(packed), 4))
    return str(ipaddress.IPv6Address(words))


def _connections(proc: Path) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc / "net" / name).read_text(encoding="ascii", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            try:
                local, remote, state = fields[1], fields[2], _TCP_STATES.get(fields[3], "OTHER")
                addr, port = (local if state == "LISTEN" else remote).split(":")
                found.append(
                    {"dst": _address(addr), "port": int(port, 16), "proto": "tcp", "state": state}
                )
            except (IndexError, ValueError):
                continue
    return found


def _remember(seen: set[Any], key: Any) -> bool:
    if key in seen:
        return False
    if len(seen) >= MAX_SEEN:
        seen.clear()
    seen.add(key)
    return True


def run(
    *,
    proc: Path,
    out: TextIO,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    until: float,
    sa_dir: Path,
) -> int:
    """Report what ``proc`` shows until ``clock()`` reaches ``until``; return the exit code."""
    emitter = _Emitter(out, clock)
    if sa_dir.exists():
        emitter.status("UNAVAILABLE", "service account token mounted")
        return EXIT_TOKEN_PRESENT
    if not proc.is_dir():
        emitter.status("UNAVAILABLE", "cannot read /proc")
        return EXIT_NO_PROC
    emitter.status("AVAILABLE", "processes and tcp sockets from /proc; file events: no evidence")
    try:
        own = (proc / "self").resolve().name
    except OSError:
        own = ""
    seen_procs: set[Any] = set()
    seen_nets: set[Any] = set()
    last_beat = clock()
    while True:
        for data in _processes(proc, own):
            if _remember(seen_procs, (data["pid"], tuple(data["argv"]))):
                emitter.emit("pod", "exec", data)
        for data in _connections(proc):
            if _remember(seen_nets, tuple(sorted(data.items()))):
                emitter.emit("pod", "net", data)
        now = clock()
        if now >= until:
            emitter.status("UNAVAILABLE", "until reached")
            return EXIT_OK
        if now - last_beat >= HEARTBEAT_S:
            emitter.emit("sensors", "heartbeat", {"sensor": "pod"})
            last_beat = now
        sleep(INTERVAL_S)


def main(argv: list[str]) -> int:
    if argv:
        sys.stderr.write("the pod sensor takes no arguments\n")
        return EXIT_USAGE
    started = time.time()
    return run(
        proc=Path("/proc"),
        out=sys.stdout,
        clock=time.time,
        sleep=time.sleep,
        until=started + LIFETIME_S,
        sa_dir=Path(SA_DIR),
    )


if __name__ == "__main__":  # pragma: no cover - the image's entrypoint
    sys.exit(main(sys.argv[1:]))
