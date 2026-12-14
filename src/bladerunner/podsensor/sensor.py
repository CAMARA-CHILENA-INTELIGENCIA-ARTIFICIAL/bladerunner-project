# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor (TASK-014, ADR-014 5): the program of the ephemeral container ``br-sensor-<sid>``.

It shares the target container's process namespace and reads ``/proc``: for each process its
argv (``cmdline``) and uid (``status``), and the TCP sockets of ``/proc/net/tcp`` and ``tcp6``.
It never reads a process's environment, executable link, working folder, open files or memory.
It does not see file events: it says so ("file events: no evidence"), it does not report "clean".

It writes one JSON object per line on stdout, ASCII only, each line at most ``MAX_LINE_BYTES``, with
a rising sequence number and a heartbeat; the controller reads that stream as hostile data
(``pods/log``). Each argv is bounded (``MAX_ARGV_ITEMS`` items of ``MAX_ARG_CHARS``), and the
high-confidence secret shapes are omitted before anything is written, because the kubelet keeps this
stdout as the container's log for the pod's life (W3): the value after a flag whose name looks
sensitive, the values of the ``Authorization``, ``Cookie``, ``Private-Token`` and ``X-*-Key``,
``X-*-Token`` and ``X-*-Secret`` headers, ``Bearer`` and ``Basic`` tokens, the password of a URL and
an http(s) URL's token alone (``https://TOKEN@host``), sensitive ``NAME=value`` and ``NAME: value``
assignments (spaces around ``=`` too; quoted or not, a backslash escaping inside the quotes; names
ending in KEY, TOKEN, SECRET, PASSWORD, PASSWD, PASS or PWD), the well-known token prefixes
(``AKIA``/``ASIA``, ``sk-``, ``xox?-``, ``gh?_``, ``github_pat_``, ``glpat-`` and a JWT), the glued
``-p`` of mysql and mariadb, the ``-p`` of sshpass and the ``-a`` of redis-cli (glued or apart, a
value that starts with ``-`` too), the password of curl's ``-u`` and ``--user``, and ``aws configure
set``'s secret. The tool is recognised anywhere in the command line, behind ``sudo``, ``env``,
``timeout`` and the like, and with options before ``aws``'s subcommand. Where a bound cuts an item
(its length, or the bytes of the cmdline read), the word at the cut, or the quoted value the cut
left open, is omitted whole before the ``[truncated]`` mark: a secret the cut split is one no
pattern sees whole. The controller redacts again before storing (ADR-011).

A scan's work is bounded whatever the agent runs (V1, security I1): a process is known by its
pid, its start time and ``comm`` (``/proc/<pid>/stat``; an ``exec`` sets ``comm`` to the new
file's name) and a hash of its ``cmdline`` read up to ``MAX_CMDLINE_BYTES``, so its argv is
parsed and redacted once, when it is new. An ``exec`` under the same pid is new again when it
changes the program's name or any byte of the first ``MAX_CMDLINE_BYTES`` of its argv; one that
changes neither is not reported. The cmdline of every process is read up to ``MAX_KEY_BYTES``
at each scan; one whose first ``MAX_KEY_BYTES`` are full is read up to ``MAX_CMDLINE_BYTES``
for its hash, within ``MAX_SCAN_READ_BYTES`` a scan; past it the rest wait for a later scan,
declared DEGRADED (``read budget reached``). ``RECHECK_SHARE`` (half) of each scan's reads go to
the processes checked longest ago, and what either side leaves unused goes to the other: a flood
of new processes delays the re-check of ``N`` processes by at most ``ceil(N / 64)`` scans (64 is
half of ``MAX_SCAN_READ_BYTES // MAX_CMDLINE_BYTES``). New processes are read in pid order, not in
the order they appeared, so under a lasting flood a new one may wait longer. One scan
parses at most ``MAX_SCAN_ARGV_BYTES`` of new argv, past which each new process gets its first
``MIN_ARGV_BYTES``, marked ``truncated``. One scan reports at most ``MAX_NETS_PER_SCAN`` new
connections, after its ``exec`` events; past it the rest wait ahead of newer ones, oldest first,
declared DEGRADED (``net cap reached``): a connection still open is reported within
``ceil(backlog / MAX_NETS_PER_SCAN)`` scans, and one that closes before its turn is not reported.
Each heartbeat carries ``poll_s``, the longest time
between the starts of two scans since the last one: the window in which a process could come and
go unseen. A poll longer than ``SCAN_SLOW_S`` sends the heartbeat at once, and the reader declares
it (DEGRADED ``scan_slow``).

It takes no argument and no environment (the admission policy forbids both): it stops by itself
``LIFETIME_S`` after it starts, the longest a hunt session can last. The controller knows the
session from the container's name. With a service account token mounted it stops at once with a
declared status: a sensor must hold no credential. Standard library only, no network, no
subprocess, no ``bladerunner`` import: the sensor image copies this file alone.
"""

from __future__ import annotations

import hashlib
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
SCAN_SLOW_S = 10.0  # a longer poll is declared (the reader's ``scan_slow``)
LIFETIME_S = 4 * 3600
MAX_LINE_BYTES = 64 * 1024
MAX_ARGV_ITEMS = 256
MAX_ARG_CHARS = 4096
MAX_PROCS_PER_SCAN = 4096
MAX_KEY_BYTES = 4096  # of the cmdline, read at every scan for the dedupe key
MAX_CMDLINE_BYTES = 64 * 1024  # of a new process's cmdline: a line holds no more
MAX_SCAN_ARGV_BYTES = 256 * 1024  # of new argv parsed in one scan
MAX_SCAN_READ_BYTES = 8 * 1024 * 1024  # of cmdlines read in full for their hash in one scan
MIN_ARGV_BYTES = 1024  # of a new process's cmdline once the scan's budget is spent
RECHECK_SHARE = 0.5  # of the read budget kept for the processes already checked
MAX_NETS_PER_SCAN = 64  # new connections reported in one scan; the rest wait, oldest first
MAX_SEEN = 65536
OMITTED = "[omitted]"
TRUNCATED = "[truncated]"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TOKEN_PRESENT = 3
EXIT_NO_PROC = 4
EXIT_FS_ERROR = 5

_SENSITIVE = re.compile(r"pass|secret|token|key|credential|auth|cookie|session", re.IGNORECASE)
# The high-confidence shapes, redacted before anything is written (W3): the kubelet keeps this
# stdout as the container's log for the pod's life, outside Bladerunner. The controller redacts
# again before storing (ADR-011).
_HEADER = re.compile(
    r"(?i)\b((?:(?:proxy-)?authorization|(?:set-)?cookie|private-token"
    r"|x-[a-z0-9-]{0,64}(?:key|token|secret))\s*:\s*)((?:bearer|basic)\s+)?[^\"'\r\n]+"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[^\s\"',;]+")
# The scheme starts where no scheme character stands before it: tried at every position of a long
# item, the pattern scanned to the item's end from each one (quadratic; V1, security I1).
_USERINFO = re.compile(r"((?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@\"']*:)[^/\s@\"']+@")
_URL_TOKEN = re.compile(r"(?i)(https?://)[^/\s:@\"'\[]+@")  # https://TOKEN@host
# A quoted value is taken whole, spaces included: it ends at the first quote of its kind followed
# by the end of the item, a space or one of ``,;}])&|<>:``, or, when there is none, at the end of
# the item. Inside double quotes a backslash escapes the next character (``\"``). A first quote
# of its kind glued to more text (``"a"b" c"``: a shell reopens there), or, inside single quotes,
# after an odd run of backslashes (a shell ends the value there, a language does not), runs the
# value to the end of the item, which hides every reading.
# ``$'...'`` is a quoted value too.
_CLOSES = r"(?=[\s,;}\])&|<>:]|\Z)"
_QUOTED = (
    rf"\$?(?:'(?:[^'\\]|\\\\|\\(?!'))*(?:'{_CLOSES}|[\s\S]*)"
    rf"|\"(?:[^\"\\]|\\[\s\S]?)*(?:\"{_CLOSES}|[\s\S]*))"
)
# ``NAME=value``, with spaces or tabs around ``=`` too (``password = 'x y'``). A value that is a
# sensitive name, a colon and a value of its own (``password = token: x``) is omitted whole, both
# readings at once; a sensitive word inside an unquoted value (``pass=Xkey:Y``) is part of it, and
# so is a quoted part glued to it (``x'a b'``, one word to a shell).
_NAME = r"[a-z0-9_]*(?:key|token|secret|password|passwd|pass|pwd)"
_ASSIGNED = re.compile(
    rf"(?i)\b({_NAME}[ \t]*=[ \t]*)"
    rf"(?:{_NAME}[\"']?[ \t]*:[ \t]*(?:{_QUOTED}|[^\s&;\"']+{_QUOTED}?)|{_QUOTED}"
    rf"|[^\s&;\"']+{_QUOTED}?)"
)
# ``password: x``, ``DB_PASSWORD:'x y'`` and ``"password": "x"``: the name, then a colon.
_COLON = re.compile(
    r"(?i)\b([a-z0-9_]*(?:key|token|secret|password|passwd|pass|pwd)[\"']?\s*:[ \t]*)"
    rf"({_QUOTED}|[^\s\"']+{_QUOTED}?)"
)
# Well-known token prefixes, each where no letter or digit stands before it (V6, security M3).
# A JWT only after a character that cannot be part of it, as the controller's stage: after a
# ``-`` it was tried at every ``eyJ`` and scanned to the item's end (quadratic).
_PREFIXED = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|xox[a-z]-[A-Za-z0-9-]{10,}"
    r"|[rs]k_(?:live|test|prod)_[A-Za-z0-9]{16,}|gh[a-z]_[A-Za-z0-9]{36,}|github_pat_\w{22,}"
    r"|glpat-[\w-]{20,})"
    r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*"
)
# Tools whose short flag takes a password: written together (``-pX``) and, for some, apart; apart,
# the next item is always the value, also when it starts with ``-`` (V6, code M-6).
_GLUED_FLAG = {"mysql": "-p", "mariadb": "-p", "sshpass": "-p", "redis-cli": "-a"}
_APART_FLAG = {"sshpass": "-p", "redis-cli": "-a"}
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
        line = json.dumps(event, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        argv = data.get("argv")
        while len(line) + 1 > MAX_LINE_BYTES and isinstance(argv, list) and argv:
            # halve while far over the cap, then drop one item at a time; the cap counts the "\n"
            keep = len(argv) // 2 if len(line) > 2 * MAX_LINE_BYTES else len(argv) - 1
            del argv[keep:]
            data["truncated"] = True
            line = json.dumps(event, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        self._out.write(line + "\n")
        self._out.flush()

    def status(self, status: str, reason: str) -> None:
        self.emit("sensors", "sensor_status", {"sensor": "pod", "status": status, "reason": reason})


# The end of an assignment's name, ``key=`` or ``key:`` (a JSON key's closing quote too): a cut
# reads the quotes again from the last one, so a stray quote before it cannot pair with the
# opening quote of its value. A copy of the controller's rule (``hunt/redaction.py``), which
# this file cannot import.
_ASSIGNMENT_MARK = re.compile(r"\w[\"']?[ \t]*[=:]")


def _open_quote(text: str, begin: int) -> int:
    """Where the quoted value still open at the end of ``text`` opened, reading its quotes from
    ``begin`` as the patterns read them but closing fewer: a value closes at the first quote of
    its kind followed by a space or one of ``,;}])`` (not by the cut, whose next character is
    unknown, and not by ``&|<>:``, which the patterns also accept, so that the ``"`` of
    ``{"name":`` stays open at a cut), and inside double quotes a backslash escapes the next
    character. A value opens at the start of the word glued to its opening quote. A first such
    quote glued to more text, or, inside single quotes, after an odd run of backslashes (a shell
    ends the value there and a language that escapes it does not), leaves the value open to the
    end, which hides every reading. ``len(text)`` when none is open."""
    quote, opened, escaped, backslashes = "", len(text), False, 0
    for index in range(begin, len(text)):
        char = text[index]
        if escaped:
            escaped = False
        elif quote:
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                if backslashes % 2 or not (
                    index + 1 < len(text)
                    and (text[index + 1].isspace() or text[index + 1] in ",;}])")
                ):
                    return opened  # glued to more text, or ``\'``: open to the end
                quote = ""
        elif char in "'\"":
            quote, opened = char, index
            while opened > begin and text[opened - 1] not in " \t\n=:,;{}[]()\"'":
                opened -= 1  # a word glued to the quote is part of the value (``x'a b'``)
        backslashes = backslashes + 1 if char == "\\" else 0
    return opened if quote else len(text)


def _start_of_cut(text: str) -> int:
    """Where the part of a cut ``text`` to hide starts: the earliest of the start of its last word
    (the run of non-space characters at its end), the opening of a quoted value still open at the
    cut, read from the text's start, and the same read from the last assignment's name, which a
    stray quote earlier in the text cannot hide. A quoted value may hold spaces.

    It is hidden whole, however long: any bound would split a secret that straddles it.
    """
    start = len(text)
    while start > 0 and not text[start - 1].isspace():
        start -= 1
    mark = None
    for mark in _ASSIGNMENT_MARK.finditer(text):
        pass
    after_mark = _open_quote(text, mark.end()) if mark is not None else len(text)
    return min(start, _open_quote(text, 0), after_mark)


def _hide_cut(text: str) -> str:
    """``text``, cut at its end, with its end omitted from ``_start_of_cut``: a secret split by the
    cut is one no pattern sees whole, and any bound would split it again."""
    start = _start_of_cut(text)
    return text[:start] + OMITTED if start < len(text) else text


def _bounded_argv(raw: bytes, cut_tail: bool = False) -> tuple[list[str], bool]:
    """The argv in ``raw``, bounded and redacted. ``cut_tail``: ``raw`` ends inside an item (the
    cmdline was read up to a limit), whose last word is then hidden."""
    items = raw.rstrip(b"\0").split(b"\0")
    truncated = len(items) > MAX_ARGV_ITEMS
    argv: list[str] = []
    omit_next = False
    for index, item in enumerate(items[:MAX_ARGV_ITEMS]):
        text = item.decode("utf-8", errors="backslashreplace")
        if cut_tail and index == len(items) - 1:
            text = _hide_cut(text)
        if len(text) > MAX_ARG_CHARS:
            text = _hide_cut(text[:MAX_ARG_CHARS]) + TRUNCATED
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
    return _redact(argv), truncated


def _tool(item: str) -> str | None:
    """The known tool an argv item runs, by its program's name (``mysqldump`` is a ``mysql``
    tool), wherever it stands: behind ``sudo``, ``env``, ``timeout`` and the like."""
    name = item.rsplit("/", 1)[-1].lower()
    return next((tool for tool in _GLUED_FLAG if name.startswith(tool)), None)


def _curl_login(text: str) -> str:
    """``user:password`` with the password omitted; a user alone is kept (curl asks)."""
    user, sep, _ = text.partition(":")
    return user + ":" + OMITTED if sep else text


def _colon_value(match: re.Match[str]) -> str:
    """The name and its colon, then the value omitted; a quoted value keeps its quotes."""
    value = match.group(2)
    dollar = "$" if value[:2] in ("$'", '$"') else ""
    value = value[len(dollar) :]
    quote = value[0] if value[0] in "'\"" else ""
    closing = quote if quote and len(value) > 1 and value.endswith(quote) else ""
    return match.group(1) + dollar + quote + OMITTED + closing


_WORD_START = re.compile(r"\b\w")
_QUOTED_ASSIGNMENT = (
    re.compile(rf"(?i)\b{_NAME}[ \t]*=[ \t]*{_QUOTED}"),
    re.compile(rf"(?i)\b{_NAME}[\"']?\s*:[ \t]*{_QUOTED}"),
)


def _widen(text: str) -> str:
    """``text`` with what follows a quoted sensitive value omitted when a sensitive assignment
    inside that value opens a quote that closes after it (``key = 'a ; pass= ' b c '``): one
    reading ends the outer value first and the other the inner one, so the text up to the later
    end goes too. Each inner value either ends inside the outer one or ends the search."""
    kept, cursor = [], 0
    for outer in sorted(
        (m for pattern in _QUOTED_ASSIGNMENT for m in pattern.finditer(text)),
        key=lambda m: m.start(),
    ):
        if outer.start() < cursor:
            continue
        end = outer.end()
        for word in _WORD_START.finditer(text, outer.start() + 1, outer.end()):
            for pattern in _QUOTED_ASSIGNMENT:
                inner = pattern.match(text, word.start())
                if inner is not None and inner.end() > end:
                    end = inner.end()
            if end == len(text):
                break
        if end > outer.end():
            kept += [text[cursor : outer.end()], OMITTED]
            cursor = end
    return "".join(kept) + text[cursor:]


def _redact(argv: list[str]) -> list[str]:
    """``argv`` with the high-confidence secret shapes omitted (W3). The tool is recognised at any
    position (round 2, I1), as the controller's stage does: a wrapper or the tool's own options
    before its subcommand never hide it."""
    out: list[str] = []
    glued: str | None = None
    apart: str | None = None
    aws = 0  # 1 after ``aws``, 2 after its ``configure``, 3 after ``set``
    curl = False
    previous = ""
    for text in argv:
        hidden = (apart is not None and previous == apart) or (
            aws == 3 and previous != "set" and _SENSITIVE.search(previous) is not None
        )
        if hidden:
            out.append(OMITTED)
            previous = text
            continue
        if curl and previous in ("-u", "--user"):
            text = _curl_login(text)
        elif curl and text.startswith("--user="):
            text = "--user=" + _curl_login(text.removeprefix("--user="))
        elif curl and text.startswith("-u") and len(text) > 2:
            text = "-u" + _curl_login(text[2:])
        if glued is not None and len(text) > 2 and text.startswith(glued) and text != OMITTED:
            text = glued + OMITTED
        tool = None if text.startswith("-") else _tool(text)
        if tool is not None:
            glued, apart = _GLUED_FLAG[tool], _APART_FLAG.get(tool)
        name = text.rsplit("/", 1)[-1].lower()
        if name == "aws":
            aws = 1
        elif (aws, text) in ((1, "configure"), (2, "set")):
            aws += 1
        curl = curl or name == "curl"
        text = _HEADER.sub(lambda m: m.group(1) + (m.group(2) or "") + OMITTED, text)
        text = _BEARER.sub(lambda m: m.group(1) + OMITTED, text)
        text = _USERINFO.sub(lambda m: m.group(1) + OMITTED + "@", text)
        text = _URL_TOKEN.sub(lambda m: m.group(1) + OMITTED + "@", text)
        text = _ASSIGNED.sub(lambda m: m.group(1) + OMITTED, _widen(text))
        text = _COLON.sub(_colon_value, text)
        text = _PREFIXED.sub(OMITTED, text)
        out.append(text)
        previous = text
    return out


def _read_status_uid(folder: Path) -> int:
    for line in (folder / "status").read_text(encoding="ascii", errors="replace").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    raise ValueError("no Uid line")


def _proc_key(pid: int, start: bytes, head: bytes) -> bytes:
    """A fixed-size dedupe key: the memory of the seen set does not grow with argv. ``start`` (the
    start time and ``comm``) tells a reused pid and a new program apart; the cmdline, an ``exec``
    that keeps the program's name."""
    digest = hashlib.blake2b(digest_size=16)
    for part in (pid.to_bytes(4, "big"), len(start).to_bytes(2, "big"), start, head):
        digest.update(part)
    return digest.digest()


def _identity(folder: Path) -> bytes:
    """Field 22 of ``stat`` (the start time), counted after the ``comm`` in parentheses (which may
    hold any), and the ``comm`` itself (field 2), which an ``exec`` sets."""
    head, _, rest = (folder / "stat").read_bytes().rpartition(b")")
    return rest.split()[19] + b"\0" + head.partition(b"(")[2]


def _read_head(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit)


def _processes(
    proc: Path, own: str, seen: _Seen, checked: dict[int, int], scan: int
) -> tuple[list[dict[str, Any]], int, int]:
    """The event data of the new processes among the newest ``MAX_PROCS_PER_SCAN``, how many were
    listed, and how many were left for the next scan (the read budget). ``checked`` holds the
    scan at which each full-headed process was last hashed; only a new process's argv is parsed."""
    found: list[dict[str, Any]] = []
    folders = sorted((p for p in proc.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    listed: list[tuple[int, Path, bytes, bytes]] = []
    for folder in folders[-MAX_PROCS_PER_SCAN:]:
        if folder.name == own:
            continue
        try:
            identity = _identity(folder)
            head = _read_head(folder / "cmdline", MAX_KEY_BYTES)
        except (OSError, ValueError, IndexError):
            continue  # gone between the listing and the read, or unreadable: nothing to report
        if head:  # else a kernel thread or a zombie
            listed.append((int(folder.name), folder, identity, head))
    keys: dict[int, bytes] = {}
    full = []
    for pid, folder, identity, head in listed:
        if len(head) < MAX_KEY_BYTES:
            keys[pid] = _proc_key(pid, identity, head)
        else:
            full.append((checked.get(pid, -1), pid, folder, identity))
    # The reads are shared: ``RECHECK_SHARE`` of them is kept for the processes already checked,
    # the ones checked longest ago first, and the rest go to new ones in pid order; what one side
    # leaves unused goes to the other. A flood of new processes cannot hold back a re-check.
    recheck = sorted(item for item in full if item[0] >= 0)
    new = [item for item in full if item[0] < 0]
    reads = MAX_SCAN_READ_BYTES // MAX_CMDLINE_BYTES
    old = min(len(recheck), max(int(reads * RECHECK_SHARE), reads - len(new)))
    fresh = min(len(new), reads - old)
    deferred = len(full) - old - fresh
    for _, pid, folder, identity in recheck[:old] + new[:fresh]:
        try:
            keys[pid] = _proc_key(pid, identity, _read_head(folder / "cmdline", MAX_CMDLINE_BYTES))
        except OSError:
            continue
        checked[pid] = scan
    alive = {pid for pid, *_ in listed}
    for pid in [p for p in checked if p not in alive]:
        del checked[pid]  # a process gone: its pid may come back as another one
    budget = MAX_SCAN_ARGV_BYTES
    for pid, folder, _, _ in listed:
        key = keys.get(pid)
        if key is None or key in seen:
            continue
        limit = max(MIN_ARGV_BYTES, min(MAX_CMDLINE_BYTES, budget))
        try:
            raw = _read_head(folder / "cmdline", limit + 1)
            uid = _read_status_uid(folder)
        except (OSError, ValueError, IndexError):
            continue
        if not raw:
            continue
        seen.add(key)
        budget = max(0, budget - min(len(raw), limit))
        # a cut that splits an item: neither the last byte kept nor the first one left is a NUL
        cut_tail = len(raw) > limit and raw[limit - 1] != 0 and raw[limit] != 0
        argv, truncated = _bounded_argv(raw[:limit], cut_tail)
        data: dict[str, Any] = {"argv": argv, "pid": pid, "uid": uid}
        if truncated or len(raw) > limit:
            data["truncated"] = True
        found.append(data)
    return found, len(folders), deferred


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


class _Seen:
    """What was already reported, at most ``MAX_SEEN`` keys; the oldest are forgotten first."""

    def __init__(self) -> None:
        self._keys: dict[Any, None] = {}
        self.forgot = False

    def __contains__(self, key: Any) -> bool:
        return key in self._keys

    def add(self, key: Any) -> bool:
        if key in self._keys:
            return False
        while len(self._keys) >= MAX_SEEN:
            del self._keys[next(iter(self._keys))]
            self.forgot = True
        self._keys[key] = None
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
    try:
        token = sa_dir.exists()
    except OSError:
        emitter.status("UNAVAILABLE", "cannot check for a service account token")
        return EXIT_FS_ERROR
    if token:
        emitter.status("UNAVAILABLE", "service account token mounted")
        return EXIT_TOKEN_PRESENT
    if not proc.is_dir():
        emitter.status("UNAVAILABLE", "cannot read /proc")
        return EXIT_NO_PROC
    emitter.status(
        "AVAILABLE",
        f"processes polled every {INTERVAL_S:g} s or more (a poll over {SCAN_SLOW_S:g} s is "
        "declared, a shorter one is not) and tcp sockets from /proc; "
        "shorter-lived processes: no evidence; file events: no evidence",
    )
    try:
        own = (proc / "self").resolve().name
    except OSError:
        own = ""
    try:
        return _loop(proc, own, emitter, clock, sleep, until)
    except OSError as exc:
        emitter.status("UNAVAILABLE", f"cannot read /proc: {type(exc).__name__}")
        return EXIT_FS_ERROR


def _loop(
    proc: Path,
    own: str,
    emitter: _Emitter,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    until: float,
) -> int:
    procs, nets = _Seen(), _Seen()
    declared_forgetting = False
    capped = False  # declared when the cap is reached, again only after it was left
    deferring = False  # the same for the read budget
    net_capped = False  # the same for the net cap
    pending: dict[Any, dict[str, Any]] = {}  # new connections the cap left, oldest first
    checked: dict[int, int] = {}
    scan = 0
    last_beat = clock()
    last_start: float | None = None
    longest = 0.0  # the longest poll since the last heartbeat
    while True:
        start = clock()
        if last_start is not None:
            longest = max(longest, start - last_start)
        last_start = start
        scan += 1
        found, listed, deferred = _processes(proc, own, procs, checked, scan)
        if deferred and not deferring:
            emitter.status(
                "DEGRADED", f"read budget reached: {deferred} processes left for the next scan"
            )
        deferring = deferred > 0
        if listed > MAX_PROCS_PER_SCAN and not capped:
            emitter.status(
                "DEGRADED", f"process cap reached: {listed} seen, {MAX_PROCS_PER_SCAN} scanned"
            )
        capped = listed > MAX_PROCS_PER_SCAN
        for data in found:
            emitter.emit("pod", "exec", data)
        # The connections the cap left wait ahead of newer ones, oldest first, while they stay
        # open: one that closes before its turn is not reported (the cap was declared).
        now_open: dict[Any, dict[str, Any]] = {}
        for data in _connections(proc):
            key = tuple(sorted(data.items()))
            if key not in nets:
                now_open.setdefault(key, data)
        pending = {key: data for key, data in pending.items() if key in now_open}
        for key, data in now_open.items():
            pending.setdefault(key, data)
        left = len(pending) - MAX_NETS_PER_SCAN
        if left > 0 and not net_capped:
            emitter.status(
                "DEGRADED", f"net cap reached: {left} connections left for the next scan"
            )
        net_capped = left > 0
        for key, data in list(pending.items())[:MAX_NETS_PER_SCAN]:  # after the exec events
            del pending[key]
            nets.add(key)
            emitter.emit("pod", "net", data)
        if (procs.forgot or nets.forgot) and not declared_forgetting:
            emitter.status(
                "DEGRADED", "dedupe cap reached: oldest entries forgotten, repeats possible"
            )
            declared_forgetting = True
        now = clock()
        if now >= until:
            emitter.status("UNAVAILABLE", "until reached")
            return EXIT_OK
        if now - last_beat >= HEARTBEAT_S or longest > SCAN_SLOW_S:
            emitter.emit("sensors", "heartbeat", {"sensor": "pod", "poll_s": round(longest, 3)})
            last_beat, longest = now, 0.0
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
