# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor (TASK-014, ADR-014 5): the program of the ephemeral container ``br-sensor-<sid>``.

It shares the target container's process namespace and reads ``/proc``: for each process its
argv (``cmdline``) and uid (``status``), and the TCP sockets of ``/proc/net/tcp`` and ``tcp6``.
It never reads a process's environment, executable link, working folder, open files or memory.
It does not see file events: it says so ("file events: no evidence"), it does not report "clean".

What a process controls in ``/proc`` never hides it. ``status`` is read as bytes and split at
``\n`` only: the kernel escapes it in the ``Name:`` line, which the process sets, and not ``\r``
or ``\x0b``. A process listed and still there that cannot be read, or whose uid cannot, is
declared DEGRADED (``unreadable process``), and its argv, when it was read, is reported without
a uid; one that ended in between is not declared. A live process (neither a zombie nor a kernel
thread) whose cmdline reads empty at two scans in a row, as one that unmapped its argv does, is
reported once with an empty argv marked ``truncated``: an ``exec`` under way or an exit reads
empty for a moment, so one scan is not enough. A tcp table that cannot be read is declared
DEGRADED (``connections unreadable``); a kernel without ``tcp6`` is not.

It writes one JSON object per line on stdout, ASCII only, each line at most ``MAX_LINE_BYTES``, with
a rising sequence number and a heartbeat; the controller reads that stream as hostile data
(``pods/log``). Each argv is bounded (``MAX_ARGV_ITEMS`` items of ``MAX_ARG_CHARS``), and the
high-confidence secret shapes are omitted before anything is written, because the kubelet keeps this
stdout as the container's log for the pod's life: the value after a flag whose name looks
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

A scan's work is bounded whatever the agent runs: a process is known by its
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

A connection is reported by its destination, port and state, once while it stays open. One more to
the same place (the last was gone, or its socket is another) is reported again, ``MIN_REPEAT_S``
after the last report at the earliest, by the monotonic clock, if it is still open then. These
repetitions take what the new ones leave of a scan's cap, the one reported longest ago first, and
have a bound of their own for the run: ``REPEATS_AT_ONCE`` and ``REPEATS_A_MINUTE`` more, 3 904 in
4 h, half of the events the session has room for (``hunt.sensor_limits``). That some wait for it is
written once (``repeat cap reached``, which the detectors read: ``hunt.detectors.coverage``).

The first scan sends a heartbeat, so that an action taken right after has one from before it, and
then there is one every ``HEARTBEAT_S``. Each carries ``poll_s``, the longest time
between the starts of two scans since the last one: the window in which a process could come and
go unseen. A poll longer than ``SCAN_SLOW_S`` sends the heartbeat at once, and the reader declares
it (DEGRADED ``scan_slow``).

Every ``INVENTORY_S``, from the first scan on, it writes an ``inventory``: the live processes but
itself (pid, uid, state, start time, threads; no argv, which the ``exec`` events carry) and the
current TCP connections, the ones that are not listeners first, at most ``MAX_INVENTORY_PROCS`` and
``MAX_INVENTORY_NETS`` with the totals and ``truncated``. Connections that cannot be read are null,
never an empty list.

Each heartbeat also says what its scan (``scan_start``) counted (ADR-016 item 7): ``stopped`` and
``not_stopped`` processes of any uid. A process is stopped only if each of its live threads is in
state ``T``; one that went away or appeared while the scan ran was not. The count leaves out only
this sensor and PID 1, each by its pid and the start time it had when the sensor began
(``sensor_pid``, ``sensor_start``, ``pid1_start``), and zombies with no live thread. PID 1 is the
pause process only in a pod that shares its process namespace: in any other it is the agent, and
the reader must know which from the pod's spec; this file cannot tell them apart and says so here.
A scan that met a cap (``MAX_PROCS_PER_SCAN``, ``MAX_THREADS_PER_SCAN``), took over
``SCAN_SLOW_S`` (asked before each thread and at its end) or could not read something has ``complete`` false, the reason in ``partial`` and
null counts: never a zero that is not one.

While nothing but the two left out runs, it keeps a baseline (ADR-016, second amendment): each
thread's CPU time and context switches at the first such scan, whose start is ``still_since``. A
change of either, a thread that appears or goes away, a process traced by anyone, or PID 1 in a
state other than sleeping or running ends it: ``still_breaks`` counts the ends, ``still_break``
and ``still_break_at`` name the last one, and where everything is stopped again a new baseline
starts. PID 1's own counters are not compared. ``still_problem`` says why a whole scan found the
pod not still, with the same codes, from the first scan on; it is null when the pod is still and
when the scan was partial. A heartbeat is sent at once when the stillness starts or ends or that
reason changes. To take a baseline the scan reads every thread twice, and both readings must be
equal. What ran and stopped again before the first reading of its thread is not seen, though
``still_since`` names the start of that scan: the gap that ADR-016 declares, up to the end of the
first reading.

Durations and waits use the monotonic clock; the wall clock only stamps. If it is set back,
``still_since`` goes back with it, so it is never after the scan.

It takes no argument and no environment (the admission policy forbids both): it stops by itself
``LIFETIME_S`` after it starts, the longest a hunt session can last. The controller knows the
session from the container's name. Before anything else it makes itself not dumpable
(``prctl(PR_SET_DUMPABLE, 0)``), or reports nothing: its ``/proc/<pid>/fd``, its memory and ptrace
are then closed to every process without capabilities, also of its own uid (a ``kubectl exec`` in
its container), which could otherwise write heartbeats into its output. Such a process can still
stop or kill it: its silence is then ``unverified``. With a service account token mounted it stops at once with a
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
from typing import Any, NamedTuple, TextIO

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
MIN_REPEAT_S = 60.0  # between two reports of one destination, port and state
REPEATS_AT_ONCE = 64  # reports of connections seen again that a run has at its start,
REPEATS_A_MINUTE = 16  # and those it gains, up to the same number
MAX_SEEN = 65536
INVENTORY_S = 60.0
MAX_INVENTORY_PROCS = 256
MAX_INVENTORY_NETS = 128
MAX_THREADS_PER_SCAN = 8192  # whose state is read in one scan
MAX_STAT_BYTES = 4096  # of /proc/<pid>/task/<tid>/stat: about 50 numbers and a 15-byte name
MAX_STATUS_BYTES = 64 * 1024  # of its status, whose context switches come last
OMITTED = "[omitted]"
TRUNCATED = "[truncated]"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TOKEN_PRESENT = 3
EXIT_NO_PROC = 4
EXIT_FS_ERROR = 5
EXIT_DUMPABLE = 6
PR_SET_DUMPABLE = 4

_SENSITIVE = re.compile(r"pass|secret|token|key|credential|auth|cookie|session", re.IGNORECASE)
# The high-confidence shapes, redacted before anything is written: the kubelet keeps this
# stdout as the container's log for the pod's life, outside Bladerunner. The controller redacts
# again before storing (ADR-011).
# A header's value runs to the end of its line, quotes included (``Cookie: a=b; s="x"``,
# ``Digest ... response="x"``): what follows it in the item goes too. The name may be glued to
# curl's ``-H`` (``-HAuthorization: ...``) and quoted as a JSON key, with its value quoted too
# (``{"Authorization": "Basic x"}``, ``\"`` inside a shell string).
_HEADER = re.compile(
    r"(?i)(?:(?<=-H)|\b)((?:(?:proxy-)?authorization|(?:set-)?cookie|private-token"
    r"|x-[a-z0-9-]{0,64}(?:key|token|secret))(?:\\?[\"'])?\s*:\s*(?:\\?[\"'])?)"
    r"((?:bearer|basic)\s+)?[^\r\n]+"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[^\s\"',;]+")
# The scheme starts where no scheme character stands before it: tried at every position of a long
# item, the pattern scanned to the item's end from each one (quadratic).
# The userinfo ends at the last ``@`` before the host (``https://bob:p@x@host``): the user is kept
# up to its first ``:``, and the password runs to that ``@``, an ``@`` or a ``'`` inside it too.
_USERINFO = re.compile(r"((?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:\"']*:)[^/\s\"]+@")
_URL_TOKEN = re.compile(r"(?i)(https?://)[^/\s:\"'\[]+@")  # https://TOKEN@host, to its last @
# A quoted value is taken whole, spaces included: it ends at the first quote of its kind followed
# by the end of the item, a space or one of ``,;}])&|<>``, or, when there is none, at the end of
# the item. Inside double quotes a backslash escapes the next character (``\"``). A first quote
# of its kind glued to more text (``"a"b" c"``: a shell reopens there), or, inside single quotes,
# after an odd run of backslashes (a shell ends the value there, a language does not), runs the
# value to the end of the item, which hides every reading.
# ``$'...'`` is a quoted value too.
_CLOSES = r"(?=[\s,;}\])&|<>]|\Z)"
_QUOTED = (
    rf"\$?(?:'(?:[^'\\]|\\\\|\\(?!'))*(?:'{_CLOSES}|[\s\S]*)"
    rf"|\"(?:[^\"\\]|\\[\s\S]?)*(?:\"{_CLOSES}|[\s\S]*))"
)
# ``NAME=value``, with spaces or tabs around ``=`` too (``token = 'x y'``). A value that is a
# sensitive name, a colon and a value of its own (``password = token: x``) is omitted whole, both
# readings at once; a sensitive word inside an unquoted value (``pass=Xkey:Y``) is part of it, and
# so is a quoted part glued to it (``x'a b'``, one word to a shell).
_NAME = r"[a-z0-9_]*(?:key|token|secret|password|passwd|pass|pwd)"
_ASSIGNED = re.compile(
    rf"(?i)\b({_NAME}[ \t]*=[ \t]*)"
    rf"(?:{_NAME}[\"']?[ \t]*:[ \t]*(?:{_QUOTED}|[^\s&;\"']+{_QUOTED}?)|{_QUOTED}"
    rf"|[^\s&;\"']+{_QUOTED}?)"
)
# ``password: x``, ``DB_TOKEN:'x y'`` and ``"password": "x"``: the name, then a colon. The name's
# closing quote may be escaped, as JSON written inside a shell string (``{\"password\": \"x\"}``).
_COLON = re.compile(
    r"(?i)\b([a-z0-9_]*(?:key|token|secret|password|passwd|pass|pwd)(?:\\?[\"'])?\s*:[ \t]*)"
    rf"({_QUOTED}|[^\s\"']+{_QUOTED}?)"
)
# Well-known token prefixes, each where no letter or digit stands before it.
# A JWT only after a character that cannot be part of it, as the controller's stage: after a
# ``-`` it was tried at every ``eyJ`` and scanned to the item's end (quadratic).
_PREFIXED = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,}|xox[a-z]-[A-Za-z0-9-]{10,}"
    r"|[rs]k_(?:live|test|prod)_[A-Za-z0-9]{16,}|gh[a-z]_[A-Za-z0-9]{36,}|github_pat_\w{22,}"
    r"|glpat-[\w-]{20,})"
    r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*"
)
# Tools whose short flag takes a password: written together (``-pX``) and, for some, apart; apart,
# the next item is always the value, also when it starts with ``-``.
_GLUED_FLAG = {"mysql": "-p", "mariadb": "-p", "sshpass": "-p", "redis-cli": "-a"}
_APART_FLAG = {"sshpass": "-p", "redis-cli": "-a"}
# Why a scan gave no count, and what ended the stillness. The controller takes these only.
PARTIAL_CODES = ("process_cap", "slow", "thread_cap", "unreadable")
BREAK_CODES = (
    "context_switches",
    "cpu_time",
    "no_process",
    "not_stopped",
    "pid1_state",
    "thread_appeared",
    "thread_gone",
    "traced",
)
_ENDED = "ZXx"  # states of a thread that runs no more
_GONE = (FileNotFoundError, ProcessLookupError)  # ended between the listing and the read
_UNREADABLE = (OSError, ValueError, IndexError)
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
    unknown, and not by ``&|<>``, which the patterns also accept: a cut only hides more), and
    inside double quotes a backslash escapes the next character. A value opens at the start of
    the word glued to its opening quote. A first such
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
    for index, item in enumerate(items[:MAX_ARGV_ITEMS]):
        text = item.decode("utf-8", errors="backslashreplace")
        if cut_tail and index == len(items) - 1:
            text = _hide_cut(text)
        if len(text) > MAX_ARG_CHARS:
            text = _hide_cut(text[:MAX_ARG_CHARS]) + TRUNCATED
            truncated = True
        if text.startswith("-"):
            name, sep, _ = text.partition("=")
            if sep and _SENSITIVE.search(name):
                text = name + "=" + OMITTED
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


def _takes_value(text: str) -> bool:
    """Whether ``text`` is a sensitive option with no value of its own (``--password``): the next
    item is then its value."""
    return text.startswith("-") and "=" not in text and _SENSITIVE.search(text) is not None


def _redact(argv: list[str]) -> list[str]:
    """``argv`` with the high-confidence secret shapes omitted. The tool is recognised at any
    position, as the controller's stage does: a wrapper or the tool's own options
    before its subcommand never hide it. Each tool adds its flags to those of the tools before it,
    so a word that starts like another tool (a host ``mysql-primary``) takes none away.

    After a sensitive option with no value, the next item is omitted. When it starts with ``-`` it
    may be the key or the next option (``--no-auth-warning -a x``): it is omitted, and its own rule
    still holds for what follows it, so the key is omitted in both readings."""
    out: list[str] = []
    glued: set[str] = set()
    apart: set[str] = set()
    aws = 0  # 1 after ``aws``, 2 after its ``configure``, 3 after ``set``
    curl = False
    previous = ""
    takes_value = False  # the previous item is a sensitive option with no value
    for text in argv:
        is_value, takes_value = takes_value, False
        hidden = (previous in apart) or (
            aws == 3 and previous != "set" and _SENSITIVE.search(previous) is not None
        )
        if hidden or is_value:
            out.append(OMITTED)
            takes_value = _takes_value(text)
            previous = text if hidden or text.startswith("-") else OMITTED
            continue
        # Read before the rewrites below: ``-password`` after mysql must not become ``-p[omitted]``
        # first and lose its own rule.
        sensitive_option = _takes_value(text)
        if curl and previous in ("-u", "--user"):
            text = _curl_login(text)
        elif curl and text.startswith("--user="):
            text = "--user=" + _curl_login(text.removeprefix("--user="))
        elif curl and text.startswith("-u") and len(text) > 2:
            text = "-u" + _curl_login(text[2:])
        if len(text) > 2 and text[:2] in glued:
            text = text[:2] + OMITTED
        tool = None if text.startswith("-") else _tool(text)
        if tool is not None:
            glued.add(_GLUED_FLAG[tool])
            if tool in _APART_FLAG:
                apart.add(_APART_FLAG[tool])
        takes_value = sensitive_option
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


def _status_lines(folder: Path) -> list[bytes]:
    """The lines of ``folder``'s ``status``, split at ``\n`` only: the kernel escapes it in the
    ``Name:`` line, which the process sets, but not ``\r``, ``\x0b`` or ``\x0c``, so a reader
    that splits at those reads a line the process wrote (``x\rUid: 0``)."""
    return _read_head(folder / "status", MAX_STATUS_BYTES).split(b"\n")


def _read_status_uid(folder: Path) -> int:
    for line in _status_lines(folder):
        if line.startswith(b"Uid:"):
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


PF_KTHREAD = 0x00200000  # in the flags of ``stat`` (field 9): a kernel thread


class _Identity(NamedTuple):
    """What ``stat`` says of a process: its key, its state and whether it is a kernel thread."""

    key: bytes
    state: str
    kernel: bool


def _identity(folder: Path) -> _Identity:
    """Field 22 of ``stat`` (the start time), counted after the ``comm`` in parentheses (which may
    hold any), and the ``comm`` itself (field 2), which an ``exec`` sets; with the state (field 3)
    and the flags (field 9)."""
    head, _, rest = (folder / "stat").read_bytes().rpartition(b")")
    fields = rest.split()
    key = fields[19] + b"\0" + head.partition(b"(")[2]
    return _Identity(key, fields[0].decode("ascii"), bool(int(fields[6]) & PF_KTHREAD))


def _read_head(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(limit)


class _Found(NamedTuple):
    """What a scan of the processes found."""

    execs: list[dict[str, Any]]  # the event data of the new ones
    listed: int  # how many were listed
    deferred: int  # how many the read budget left for the next scan
    unreadable: int  # live ones that could not be read


def _processes(
    proc: Path,
    own: str,
    seen: _Seen,
    checked: dict[int, int],
    scan: int,
    empty: dict[int, bytes] | None = None,
) -> _Found:
    """The new processes among the newest ``MAX_PROCS_PER_SCAN``. ``checked`` holds the scan at
    which each full-headed process was last hashed; only a new process's argv is parsed. ``empty``
    holds the live processes whose cmdline read empty at the last scan, by pid: one still empty
    is reported with an empty argv, marked ``truncated`` (it may have unmapped its argv), and not
    before, since an ``exec`` under way or an exit reads empty for a moment. A zombie and a kernel
    thread have no cmdline. A process gone between the listing and its read is not reported; one
    still there that could not be read is counted in ``unreadable``."""
    empty = {} if empty is None else empty
    found: list[dict[str, Any]] = []
    folders = sorted((p for p in proc.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    listed: list[tuple[int, Path, bytes, bytes]] = []
    unreadable = 0
    blank: dict[int, bytes] = {}
    for folder in folders[-MAX_PROCS_PER_SCAN:]:
        if folder.name == own:
            continue
        try:
            identity = _identity(folder)
            head = _read_head(folder / "cmdline", MAX_KEY_BYTES)
        except _GONE:
            continue  # gone between the listing and the read: nothing to report
        except _UNREADABLE:
            unreadable += _alive(folder)
            continue
        if head:
            listed.append((int(folder.name), folder, identity.key, head))
        elif identity.state not in _ENDED and not identity.kernel:
            # by its start time alone: ``comm`` is the process's to change at every scan
            blank[int(folder.name)] = identity.key.partition(b"\0")[0]
    keys: dict[int, bytes] = {}
    full = []
    for pid, folder, key, head in listed:
        if len(head) < MAX_KEY_BYTES:
            keys[pid] = _proc_key(pid, key, head)
        else:
            full.append((checked.get(pid, -1), pid, folder, key))
    # The reads are shared: ``RECHECK_SHARE`` of them is kept for the processes already checked,
    # the ones checked longest ago first, and the rest go to new ones in pid order; what one side
    # leaves unused goes to the other. A flood of new processes cannot hold back a re-check.
    recheck = sorted(item for item in full if item[0] >= 0)
    new = [item for item in full if item[0] < 0]
    reads = MAX_SCAN_READ_BYTES // MAX_CMDLINE_BYTES
    old = min(len(recheck), max(int(reads * RECHECK_SHARE), reads - len(new)))
    fresh = min(len(new), reads - old)
    deferred = len(full) - old - fresh
    for _, pid, folder, key in recheck[:old] + new[:fresh]:
        try:
            keys[pid] = _proc_key(pid, key, _read_head(folder / "cmdline", MAX_CMDLINE_BYTES))
        except _GONE:
            continue
        except _UNREADABLE:
            unreadable += _alive(folder)
            continue
        checked[pid] = scan
    alive = {pid for pid, *_ in listed}
    for pid in [p for p in checked if p not in alive]:
        del checked[pid]  # a process gone: its pid may come back as another one
    budget = MAX_SCAN_ARGV_BYTES
    for pid, folder, _, _ in listed:
        known = keys.get(pid)
        if known is None or known in seen:
            continue
        limit = max(MIN_ARGV_BYTES, min(MAX_CMDLINE_BYTES, budget))
        try:
            raw = _read_head(folder / "cmdline", limit + 1)
        except _GONE:
            continue
        except _UNREADABLE:
            unreadable += _alive(folder)
            continue
        if not raw:
            continue  # emptied since: the next scan sees it empty
        seen.add(known)
        budget = max(0, budget - min(len(raw), limit))
        # a cut that splits an item: neither the last byte kept nor the first one left is a NUL
        cut_tail = len(raw) > limit and raw[limit - 1] != 0 and raw[limit] != 0
        argv, truncated = _bounded_argv(raw[:limit], cut_tail)
        data: dict[str, Any] = {"argv": argv, "pid": pid}
        unreadable += _with_uid(data, folder)
        if truncated or len(raw) > limit:
            data["truncated"] = True
        found.append(data)
    for pid, key in blank.items():
        if empty.get(pid) == key and seen.add(_proc_key(pid, key, b"")):
            data = {"argv": [], "pid": pid}
            unreadable += _with_uid(data, proc / str(pid))
            data["truncated"] = True
            found.append(data)
    empty.clear()
    empty.update(blank)
    return _Found(found, len(folders), deferred, unreadable)


def _alive(folder: Path) -> int:
    """1 if ``folder``'s process is still there, which then is not taken as gone."""
    try:
        return int((folder / "stat").exists())
    except OSError:
        return 1


def _with_uid(data: dict[str, Any], folder: Path) -> int:
    """Put the uid of ``folder``'s process in ``data``, which has none when it could not be read:
    the argv read is still reported. 1 when the process is still there and its uid could not be
    read (``unreadable``); one that ended before has no ``status`` to read."""
    try:
        data["uid"] = _read_status_uid(folder)
    except _GONE:
        return 0
    except _UNREADABLE:
        return _alive(folder)
    return 0


def _address(hex_addr: str) -> str:
    packed = bytes.fromhex(hex_addr)
    if len(packed) == 4:
        return str(ipaddress.IPv4Address(packed[::-1]))
    words = b"".join(packed[i : i + 4][::-1] for i in range(0, len(packed), 4))
    return str(ipaddress.IPv6Address(words))


def _connections(proc: Path) -> tuple[list[tuple[str, dict[str, Any]]], bool]:
    """The TCP sockets, each with what tells it from another to the same place (its local address
    and inode), and whether all of them could be read (a kernel without IPv6 has no ``tcp6``: that
    is all there is)."""
    found: list[tuple[str, dict[str, Any]]] = []
    whole = True
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc / "net" / name).read_text(encoding="ascii", errors="replace").splitlines()
        except OSError as exc:
            whole = whole and name == "tcp6" and isinstance(exc, FileNotFoundError)
            continue
        for line in lines[1:]:
            fields = line.split()
            try:
                local, remote, state = fields[1], fields[2], _TCP_STATES.get(fields[3], "OTHER")
                addr, port = (local if state == "LISTEN" else remote).split(":")
                net = {"dst": _address(addr), "port": int(port, 16), "proto": "tcp", "state": state}
                found.append((f"{local} {''.join(fields[9:10])}", net))
            except (IndexError, ValueError):
                continue
    return found, whole


class _SlowScan(Exception):
    """The scan passed ``SCAN_SLOW_S``."""


class _Thread(NamedTuple):
    """One reading of a thread."""

    tid: int
    start: int
    state: str
    ticks: int  # CPU time
    switches: int  # context switches, voluntary and not
    tracer: int  # the pid that traces it; 0 is none


class _Process(NamedTuple):
    """A live process of a scan: ``state`` is ``T`` only if every live thread is stopped."""

    pid: int
    start: int
    state: str
    threads: tuple[_Thread, ...]  # the live ones


class _Census(NamedTuple):
    """One scan's live processes, the count, and why it is not one (``partial``)."""

    processes: list[_Process]
    left_out: list[_Process]
    stopped: int
    not_stopped: int
    partial: str | None


def _pids(proc: Path) -> list[int]:
    return sorted(int(p.name) for p in proc.iterdir() if p.name.isascii() and p.name.isdigit())


def _counters(folder: Path) -> tuple[int, int]:
    """Context switches of a thread and the pid that traces it (0: none), from its ``status``."""
    switches, tracer, seen = 0, 0, 0
    for line in _status_lines(folder):
        name, _, value = line.partition(b":")
        if name == b"TracerPid":
            tracer, seen = int(value), seen + 1
        elif name in (b"voluntary_ctxt_switches", b"nonvoluntary_ctxt_switches"):
            switches, seen = switches + int(value), seen + 1
    if seen != 3:
        raise ValueError("no tracer or context switches")
    return switches, tracer


def _thread(folder: Path) -> _Thread:
    """Read a thread: the context switches first, then the state, the start time and the CPU ticks
    (fields 3, 22 and 14 + 15 of ``stat``, counted after the ``comm`` in parentheses, which may
    hold any character). A run after the first of the two reads changes the switches, so a second
    reading that finds them equal, and the thread stopped, says that it did not run in between."""
    switches, tracer = _counters(folder)
    fields = _read_head(folder / "stat", MAX_STAT_BYTES).rpartition(b")")[2].split()
    state, ticks = fields[0].decode("ascii"), int(fields[11]) + int(fields[12])
    return _Thread(int(folder.name), int(fields[19]), state, ticks, switches, tracer)


def _process(folder: Path, room: int, late: Callable[[], bool]) -> tuple[_Process | None, int]:
    """The process of ``folder`` (None: no live thread) and how many threads were read; more than
    ``room`` is ``OverflowError``, and past the scan's time ``_SlowScan``. A thread that ends while
    it is read raises one of ``_GONE``."""
    live: list[_Thread] = []
    read, start = 0, None
    for task in (folder / "task").iterdir():
        read += 1
        if read > room:
            raise OverflowError
        if late():
            raise _SlowScan
        thread = _thread(task)
        if task.name == folder.name:
            start = thread.start
        if thread.state not in _ENDED:
            live.append(thread)
    if start is None:
        raise ProcessLookupError  # its first thread is there for as long as the process is
    threads = tuple(sorted(live))  # by tid: the listing's order is the filesystem's, not ours
    state = next((thread.state for thread in threads if thread.state != "T"), "T")
    process = _Process(int(folder.name), start, state, threads)
    return (process if live else None), read


def _census(proc: Path, left_out: frozenset[tuple[int, int]], late: Callable[[], bool]) -> _Census:
    """Read every thread. ``left_out`` holds the (pid, start time) not counted; ``late`` says
    whether the scan passed its time, which is asked to its very end: what a slow read hid is not
    known, whichever process it was."""
    pids = _pids(proc)
    partial = "process_cap" if len(pids) > MAX_PROCS_PER_SCAN else None
    processes: list[_Process] = []
    out: list[_Process] = []
    changed, room = 0, MAX_THREADS_PER_SCAN
    for pid in pids[-MAX_PROCS_PER_SCAN:]:
        try:
            process, read = _process(proc / str(pid), room, late)
        except _GONE:
            changed += 1  # it ended, or one of its threads did: it was not stopped
            continue
        except _SlowScan:
            break  # said below
        except OverflowError:
            partial = partial or "thread_cap"
            break
        except _UNREADABLE:
            partial = partial or "unreadable"
            continue
        room -= read
        if process is not None:
            (out if (pid, process.start) in left_out else processes).append(process)
    # One that appeared since the listing was started by something that ran, which may have
    # stopped before it was read.
    changed += len(set(_pids(proc)) - set(pids))
    if late():
        partial = partial or "slow"
    stopped = sum(1 for process in processes if process.state == "T")
    return _Census(processes, out, stopped, len(processes) - stopped + changed, partial)


def _read_again(proc: Path, census: _Census, late: Callable[[], bool]) -> str | None:
    """Read every counted thread once more; what is not as the census read it, if anything."""
    for process in census.processes:
        for before in process.threads:
            if late():
                raise _SlowScan
            now = _thread(proc / str(process.pid) / "task" / str(before.tid))
            if now.start != before.start or now.state in _ENDED:
                return "thread_gone"
            if now.state != "T":
                return "not_stopped"
            if now.tracer:
                return "traced"
            if now.ticks != before.ticks:
                return "cpu_time"
            if now.switches != before.switches:
                return "context_switches"
    if late():
        raise _SlowScan
    return None


# (pid, tid, start time) of each thread, and its (CPU ticks, context switches).
_Baseline = dict[tuple[int, int, int], tuple[int, int]]


def _moved(before: _Baseline, now: _Baseline) -> str | None:
    """What changed between two readings of a pod where everything is stopped, if anything."""
    if before.keys() - now.keys():
        return "thread_gone"
    if now.keys() - before.keys():
        return "thread_appeared"
    if any(now[key][0] != ticks for key, (ticks, _) in before.items()):
        return "cpu_time"
    if any(now[key][1] != switches for key, (_, switches) in before.items()):
        return "context_switches"
    return None


class _Stillness:
    """Since when nothing of the pod has run, against a baseline of every thread's counters."""

    def __init__(self) -> None:
        self.since: float | None = None
        self.problem: str | None = "not_stopped"  # why not now; a pod at work is the usual one
        self.breaks = 0
        self.last: str | None = None
        self.last_at: float | None = None
        self._baseline: _Baseline = {}

    def see(
        self, proc: Path, census: _Census, start: float, late: Callable[[], bool]
    ) -> tuple[str | None, bool]:
        """Take the scan that began at ``start`` (wall clock); why it is partial after all, and
        whether there is something to tell at once: the stillness started or ended, or the reason
        why there is none changed. A partial scan never sets a baseline, and one that counted
        nothing leaves the one there is: the next whole scan compares, as the counters only grow."""
        if census.partial is not None:
            return census.partial, False
        if self.since is not None:
            self.since = min(self.since, start)  # a wall clock set back: still, by the new one
        told = self.since, self.problem
        problem = self._problem(census)
        now: _Baseline = {
            (process.pid, thread.tid, thread.start): (thread.ticks, thread.switches)
            for process in census.processes
            for thread in process.threads
        }
        ended = False
        if self.since is not None:
            moved = problem or _moved(self._baseline, now)
            if moved is not None:
                ended, self.breaks = True, self.breaks + 1
                self.last, self.last_at, self.since = moved, start, None
        if self.since is None and problem is None:
            try:
                problem = _read_again(proc, census, late)
            except _SlowScan:
                return "slow", ended
            except _GONE:
                problem = "thread_gone"
            except _UNREADABLE:
                return "unreadable", ended
            if problem is None:
                self.since, self._baseline = start, now
        self.problem = problem
        return None, ended or (self.since, self.problem) != told

    @staticmethod
    def _problem(census: _Census) -> str | None:
        """Why the pod is not still in this scan alone, if it is not."""
        if census.not_stopped:
            return "not_stopped"
        if not census.stopped:
            return "no_process"
        everyone = census.processes + census.left_out
        if any(thread.tracer for process in everyone for thread in process.threads):
            return "traced"
        if any(p.pid == 1 and p.state not in "SRDI" for p in census.left_out):
            return "pid1_state"
        return None


def _inventory(
    proc: Path, census: _Census, sensor: int | None, nets: list[dict[str, Any]], whole: bool
) -> dict[str, Any]:
    """The live processes but the sensor and the current connections, bounded."""
    live = sorted(p for p in census.processes + census.left_out if p.pid != sensor)
    processes = []
    for process in live[:MAX_INVENTORY_PROCS]:
        try:
            uid: int | None = _read_status_uid(proc / str(process.pid))
        except _UNREADABLE:
            uid = None
        processes.append(
            {
                "pid": process.pid,
                "uid": uid,
                "state": process.state,
                "start": process.start,
                "threads": len(process.threads),
            }
        )
    distinct = {tuple(net.items()): net for net in nets}.values()
    connections = sorted(distinct, key=lambda net: net["state"] == "LISTEN")
    cut = len(live) > MAX_INVENTORY_PROCS or len(connections) > MAX_INVENTORY_NETS
    return {
        "processes": processes,
        "processes_total": len(live),
        "connections": connections[:MAX_INVENTORY_NETS] if whole else None,
        "connections_total": len(nets) if whole else None,
        "truncated": cut or census.partial is not None,
    }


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


class _NetReport(NamedTuple):
    """What a scan says of the connections."""

    say: list[dict[str, Any]]  # at most ``MAX_NETS_PER_SCAN``, the new ones first
    left: int  # new ones the cap left for the next scan
    waiting: int  # used again, and due, but with no room in this scan or in the run


class _Nets:
    """The connections a run has reported, and which of those open now are to be reported.

    Everything kept is at most ``MAX_SEEN`` keys or sockets, or what one scan listed."""

    def __init__(self) -> None:
        self._said: dict[Any, float] = {}  # when each key was last reported, oldest first
        self._open: set[int] = set()  # the sockets of the last scan
        self._new: dict[Any, dict[str, Any]] = {}  # not reported yet: the cap left them
        self._again: set[Any] = set()  # reported, and used again since
        self._room = float(REPEATS_AT_ONCE)
        self._counted: float | None = None  # when ``_room`` was brought up to date
        self.forgot = False

    def scan(
        self, sockets: list[tuple[str, dict[str, Any]]], whole: bool, now: float
    ) -> _NetReport:
        """``whole``: whether all the sockets could be read; if not, none is taken as closed."""
        listed: dict[Any, dict[str, Any]] = {}
        seen: set[int] = set()
        for socket, data in sockets:
            key = tuple(sorted(data.items()))
            listed.setdefault(key, data)
            mark = hash((socket, key))
            if mark not in self._open and key in self._said:
                self._again.add(key)
            if len(seen) < MAX_SEEN:  # past it they count as new at each scan: no use is hidden
                seen.add(mark)
        if whole:
            self._open = seen
        else:  # what was not listed may be open, and what was is not new at the next scan
            for mark in seen:
                if len(self._open) < MAX_SEEN:
                    self._open.add(mark)
        # One that closes before its turn is not reported (the caps are declared).
        self._new = {key: data for key, data in self._new.items() if key in listed}
        for key, data in listed.items():
            if key not in self._said:
                self._new.setdefault(key, data)
        say = list(self._new.items())[:MAX_NETS_PER_SCAN]
        for key, _ in say:
            del self._new[key]
        again = self._due(listed, whole, now)
        most = min(MAX_NETS_PER_SCAN - len(say), int(self._room))
        self._room -= len(again[:most])
        self._again.difference_update(again[:most])
        say += [(key, listed[key]) for key in again[:most]]
        for key, _ in say:
            self._say(key, now)
        return _NetReport([data for _, data in say], len(self._new), len(again) - len(again[:most]))

    def _due(self, listed: dict[Any, dict[str, Any]], whole: bool, now: float) -> list[Any]:
        """The connections used again that may be reported now, the one reported longest ago
        first: reusing others does not put one off."""
        if self._counted is not None:
            gained = (now - self._counted) * REPEATS_A_MINUTE / 60
            self._room = min(float(REPEATS_AT_ONCE), self._room + gained)
        self._counted = now
        # One that a partial reading did not list may be open: it keeps its turn, and says nothing.
        self._again = {k for k in self._again if k in self._said and (k in listed or not whole)}
        due = [k for k in self._again if k in listed and now - self._said[k] >= MIN_REPEAT_S]
        return sorted(due, key=self._said.__getitem__)

    def _say(self, key: Any, now: float) -> None:
        self._said.pop(key, None)
        while len(self._said) >= MAX_SEEN:
            del self._said[next(iter(self._said))]
            self.forgot = True
        self._said[key] = now


def _own_pid(proc: Path) -> str:
    """This process's pid in ``proc``, or "" if it cannot be told."""
    try:
        return (proc / "self").resolve().name
    except OSError:
        return ""


def _start_time(proc: Path, pid: int | None) -> int | None:
    """The start time of ``pid``'s first thread, or None if it cannot be read."""
    try:
        return None if pid is None else _thread(proc / str(pid) / "task" / str(pid)).start
    except _UNREADABLE:
        return None


def run(
    *,
    proc: Path,
    out: TextIO,
    clock: Callable[[], float],
    mono: Callable[[], float],
    sleep: Callable[[float], None],
    until: float,
    sa_dir: Path,
) -> int:
    """Report what ``proc`` shows until ``until`` (by ``clock``, as it is now); return the exit
    code. ``clock`` (wall) only stamps; every duration and wait is measured with ``mono``."""
    end = mono() + until - clock()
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
    own = _own_pid(proc)
    try:
        return _loop(proc, own, emitter, clock, mono, sleep, end)
    except OSError as exc:
        emitter.status("UNAVAILABLE", f"cannot read /proc: {type(exc).__name__}")
        return EXIT_FS_ERROR


def _loop(
    proc: Path,
    own: str,
    emitter: _Emitter,
    clock: Callable[[], float],
    mono: Callable[[], float],
    sleep: Callable[[float], None],
    end: float,
) -> int:
    procs, nets = _Seen(), _Nets()
    declared_forgetting = False
    capped = False  # declared when the cap is reached, again only after it was left
    deferring = False  # the same for the read budget
    unreadable = False  # the same for live processes that could not be read
    blind = False  # the same for the tcp table
    empty: dict[int, bytes] = {}  # the live processes whose cmdline read empty
    net_capped = False  # the same for the net cap
    repeats_capped = False  # written once
    checked: dict[int, int] = {}
    scan = 0
    own_pid = int(own) if own.isascii() and own.isdigit() else None
    own_start, pid1_start = _start_time(proc, own_pid), _start_time(proc, 1)
    left_out = frozenset(
        (pid, began)
        for pid, began in ((own_pid, own_start), (1, pid1_start))
        if pid is not None and began is not None
    )
    still = _Stillness()
    last_inventory: float | None = None
    last_beat: float | None = None  # none yet: the first scan sends one
    last_start: float | None = None
    longest = 0.0  # the longest poll since the last heartbeat
    while True:
        start, stamp = mono(), clock()
        if last_start is not None:
            longest = max(longest, start - last_start)
        last_start = start
        scan += 1

        def late(start: float = start) -> bool:
            return mono() - start > SCAN_SLOW_S

        census = _census(proc, left_out, late)
        partial, turned = still.see(proc, census, stamp, late)
        found, listed, deferred, hidden = _processes(proc, own, procs, checked, scan, empty)
        if hidden and not unreadable:
            plural = "es" if hidden > 1 else ""
            emitter.status(
                "DEGRADED", f"unreadable process: {hidden} live process{plural} could not be read"
            )
        unreadable = hidden > 0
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
        sockets, whole = _connections(proc)
        if not whole and not blind:
            emitter.status(
                "DEGRADED", "connections unreadable: /proc/net/tcp or tcp6 could not be read"
            )
        blind = not whole
        report = nets.scan(sockets, whole, start)
        if report.left and not net_capped:
            emitter.status(
                "DEGRADED", f"net cap reached: {report.left} connections left for the next scan"
            )
        net_capped = report.left > 0
        if report.waiting and not repeats_capped:
            emitter.status(
                "AVAILABLE",
                f"repeat cap reached: {report.waiting} connections seen again wait for a later scan",
            )
            repeats_capped = True
        for data in report.say:  # after the exec events
            emitter.emit("pod", "net", data)
        if (procs.forgot or nets.forgot) and not declared_forgetting:
            emitter.status(
                "DEGRADED", "dedupe cap reached: oldest entries forgotten, repeats possible"
            )
            declared_forgetting = True
        if last_inventory is None or start - last_inventory >= INVENTORY_S:
            open_now = [data for _, data in sockets]
            emitter.emit("pod", "inventory", _inventory(proc, census, own_pid, open_now, whole))
            last_inventory = start
        now = mono()
        if now >= end:
            emitter.status("UNAVAILABLE", "until reached")
            return EXIT_OK
        due = last_beat is None or now - last_beat >= HEARTBEAT_S
        if due or longest > SCAN_SLOW_S or turned:
            complete = partial is None
            beat = {
                "sensor": "pod",
                "poll_s": round(longest, 3),
                "scan_start": stamp,
                "complete": complete,
                "partial": partial,
                "not_stopped": census.not_stopped if complete else None,
                "stopped": census.stopped if complete else None,
                "pid1_start": pid1_start,
                "sensor_pid": own_pid,
                "sensor_start": own_start,
                "still_since": still.since if complete else None,
                "still_breaks": still.breaks,
                "still_break": still.last,
                "still_break_at": still.last_at,
                "still_problem": still.problem if complete else None,
            }
            emitter.emit("sensors", "heartbeat", beat)
            last_beat, longest = now, 0.0
        sleep(INTERVAL_S)


def _undumpable() -> bool:
    """``prctl(PR_SET_DUMPABLE, 0)`` on this process: True when it took effect."""
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        args = [ctypes.c_ulong(value) for value in (PR_SET_DUMPABLE, 0, 0, 0, 0)]
        return int(libc.prctl(*args)) == 0
    except (OSError, AttributeError, TypeError):  # TypeError: no C library by that name (Windows)
        return False


def main(argv: list[str]) -> int:
    if argv:
        sys.stderr.write("the pod sensor takes no arguments\n")
        return EXIT_USAGE
    if not _undumpable():
        _Emitter(sys.stdout, time.time).status("UNAVAILABLE", "cannot become not dumpable")
        return EXIT_DUMPABLE
    started = time.time()
    return run(
        proc=Path("/proc"),
        out=sys.stdout,
        clock=time.time,
        mono=time.monotonic,
        sleep=time.sleep,
        until=started + LIFETIME_S,
        sa_dir=Path(SA_DIR),
    )


if __name__ == "__main__":  # pragma: no cover - the image's entrypoint
    sys.exit(main(sys.argv[1:]))
