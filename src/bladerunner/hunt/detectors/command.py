"""The programs a command line runs, read past a fixed list of wrappers and interpreters.

A command line is the suspect's text. ``resolve`` unwraps, up to ``MAX_DEPTH`` levels, the
wrappers and interpreters it knows (``sh``/``bash``/``dash``/``ash``/``zsh``/``ksh`` ``-c``,
``env``, ``timeout``, ``nice``, ``nohup``, ``xargs``, ``busybox <applet>``, ``python*`` with a
script or ``-m``, and ``exec``/``command`` inside a shell line) to the program each one runs. A
shell line is split only when it holds no quoting, expansion, redirection or grouping; a wrapper
whose target it cannot tell (a script file, a code string, an option it does not know, a line it
does not split) makes the result ``unresolved``, which a detector reports as a gap, never as a
command that does not match.

An item that the redaction replaced (``secret:hmac-sha256:...``, ``[omitted]``) is never read as
clean text: ``exec_items`` gives it as a lost item (None) and says it was redacted.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from bladerunner.hunt.detectors.coverage import argv_of
from bladerunner.hunt.detectors.reader import ReadEvent

MAX_DEPTH = 4
MAX_COMMANDS = 32  # of one command line
REDACTION_MARKS = ("secret:hmac-sha256:", "[omitted]")

# Shells unwrapped, with -c: sh, dash and ash read no startup file; bash only with --norc (it may
# read ~/.bashrc for -c when its input is a socket); zsh (always /etc/zshenv) and ksh (may read
# $ENV) are never unwrapped.
_SHELLS = frozenset({"sh", "bash", "dash", "ash"})
_SHELL_FLAGS = frozenset("ceuxf")
# The folders a program may be run from by path and still be recognised by its name.
SYSTEM_DIRS = frozenset(
    {"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"}
)
_SHELL_LONG = frozenset({"--norc", "--noprofile"})
_SHELL_SET_OPTIONS = frozenset({"errexit", "nounset", "xtrace", "pipefail", "noglob"})

_CODE = frozenset({"perl", "node", "nodejs", "ruby", "php", "lua", "awk", "gawk", "busybox-awk"})
_PYTHON = re.compile(r"python(?:\d+(?:\.\d+)?)?")
_PY_FLAGS = frozenset("bBdEhIOPqRsSuvVx")  # not -i: it reads code from stdin after
_PY_RUNNERS = frozenset({"runpy", "pdb", "trace", "cProfile", "profile", "code", "timeit"})
# A shell line is split only when it holds none of quoting, expansion, redirection, grouping,
# globbing or comments (``!`` is the pipeline negation: a non-interactive shell expands no history).
_SHELL_PLAIN = re.compile(r"[A-Za-z0-9_./:,=@%+\-\s;&|!]*")
_SHELL_SPLIT = re.compile(r"&&|\|\||[;&|\n]")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
_DIR_CHANGES = frozenset({"cd", "pushd", "popd"})
# Programs that run no other program and whose argv a detector needs no more than to read: with
# the rule programs, the only ones a command line can end in for a detector to say not_detected.
UNDERSTOOD = frozenset(
    {
        *("ls", "cat", "echo", "printf", "true", "false", "sleep", "grep", "egrep", "fgrep"),
        *("head", "tail", "wc", "sort", "uniq", "cut", "tr", "date", "id", "whoami"),
        *("hostname", "pwd", "mkdir", "rmdir", "rm", "cp", "mv", "ln", "touch", "chmod"),
        *("stat", "test", "[", "basename", "dirname", "uname", "ps", "df", "du", "kill"),
        *("cd", "pushd", "popd", "env", "nice"),
    }
)
# The only variables a command line may set and still be read: they change no program that runs.
_HARMLESS_VARIABLES = frozenset({"LANG", "LANGUAGE", "TZ", "TERM", "COLUMNS", "LINES", "NO_COLOR"})


@dataclass(frozen=True)
class Resolved:
    """The commands a command line runs (each program first; None for an item it lost), whether
    a wrapper's target was unknown, and whether a shell line changes its folder."""

    commands: tuple[tuple[str | None, ...], ...]
    unresolved: bool
    changes_dir: bool


def _assignment(word: object) -> bool:
    """Whether ``word`` is ``NAME=value``; any name but a harmless one (``LANG``, ``LC_*``,
    ``TZ``...) is unresolved: ``PATH``, ``HOME``, ``KUBE*``, ``PYTHON*``, ``LD_*`` and
    ``BASH_ENV`` change what runs or what it reads."""
    if type(word) is not str or not _ASSIGNMENT.fullmatch(word):
        return False
    name = word.split("=", 1)[0]
    if name not in _HARMLESS_VARIABLES and not name.startswith("LC_"):
        raise _Unresolved
    return True


def redacted(item: str) -> bool:
    return any(mark in item for mark in REDACTION_MARKS)


def exec_items(event: ReadEvent) -> tuple[tuple[str | None, ...], bool, bool]:
    """The argv items of a ``(pod, exec)`` with redacted ones lost, whether it is whole, and
    whether an item was redacted."""
    items, whole = argv_of(event)
    hidden = any(item is not None and redacted(item) for item in items)
    kept = tuple(None if item is not None and redacted(item) else item for item in items)
    return kept, whole, hidden


def basename(program: str | None) -> str | None:
    return None if program is None else program.rsplit("/", 1)[-1]


class _Unresolved(Exception):
    pass


# Shell words read past to the command they run; words that end a compound command; and words
# whose command this module does not read (a script, a function, a pattern or a trap).
_SHELL_SKIP = frozenset(
    {"!", "if", "then", "elif", "else", "while", "until", "do", "eval", "builtin"}
)
_SHELL_ENDS = frozenset({"fi", "done", "esac"})
_SHELL_REFUSED = frozenset({"case", "select", "function", "source", ".", "trap", "coproc", "alias"})
_LOOP_HEADER = re.compile(r"for [A-Za-z_][A-Za-z0-9_]*( in( .*)?)?")


def _shell_words(words: list[str]) -> list[str]:
    """The words of the command a simple shell command runs, past keywords and builtins."""
    at = 0  # never a copy per word: a line may hold tens of thousands
    while at < len(words):
        head = words[at]
        following = words[at + 1] if at + 1 < len(words) else ""
        if _assignment(head) or head in _SHELL_SKIP:
            at += 1
        elif head == "time":
            at += 2 if following == "-p" else 1
        elif head in ("exec", "command"):
            at += 1
            if head == "command" and following == "-p":
                at += 1
            elif following.startswith("-"):
                raise _Unresolved  # exec -a, command -v: not read here
        elif head in _SHELL_ENDS and at + 1 == len(words):
            return []
        elif head == "for" and _LOOP_HEADER.fullmatch(" ".join(words[at:])):
            return []  # the loop's words: its body is the next part
        elif head in _SHELL_REFUSED or head in _SHELL_ENDS or head == "for":
            raise _Unresolved
        else:
            break
    return words[at:]


class _Walk:
    def __init__(self, exact_paths: frozenset[str], strict: bool) -> None:
        self.exact_paths, self.strict = exact_paths, strict
        self.commands: list[tuple[str | None, ...]] = []
        self.changes_dir = False

    def run(self, items: Sequence[str | None], depth: int) -> None:
        if depth > MAX_DEPTH or len(self.commands) >= MAX_COMMANDS:
            raise _Unresolved
        if not items:
            raise _Unresolved
        first = items[0]
        if self.strict and type(first) is str and "/" in first:
            folder = first.rsplit("/", 1)[0] or "/"
            if folder not in SYSTEM_DIRS and first not in self.exact_paths:
                raise _Unresolved  # a program run from a folder of its own: not known by name
        name = basename(first)
        rest = list(items[1:])
        if name is None:
            self.commands.append(tuple(items))
        elif name in _SHELLS:
            self._shell(name, rest, depth)
        elif _PYTHON.fullmatch(name):
            self._python(rest, depth)
        elif name in _CODE:
            raise _Unresolved
        elif name == "env":
            self._env(items, rest, depth)
        elif name == "timeout":
            self.run(_after_duration(rest), depth + 1)
        elif name == "nice":
            self._nice(items, rest, depth)
        elif name == "nohup":
            self.run(rest[1:] if rest[:1] == ["--"] else rest, depth + 1)
        elif name == "xargs":
            self.run((*_xargs_target(rest), None), depth + 1)  # items from its input: lost
        elif name == "busybox":
            self.run(rest, depth + 1)
        else:
            if name in _DIR_CHANGES:
                self.changes_dir = True
            self.commands.append(tuple(items))

    def _shell(self, name: str, rest: list[str | None], depth: int) -> None:
        index, code, norc = 0, False, False
        while index < len(rest):
            item = rest[index]
            if type(item) is not str:
                raise _Unresolved
            if item == "--":
                index += 1
                break
            if item in ("-o", "+o"):
                following = rest[index + 1] if index + 1 < len(rest) else None
                if following not in _SHELL_SET_OPTIONS:
                    raise _Unresolved
                index += 2
                continue
            if item in _SHELL_LONG:
                norc = norc or item == "--norc"
                index += 1
                continue
            if item[:1] in ("-", "+") and len(item) > 1:
                if not set(item[1:]) <= _SHELL_FLAGS:
                    raise _Unresolved  # -l, -i, --login, --rcfile: startup files or a session
                code = code or "c" in item[1:]
                index += 1
                continue
            break
        if name == "bash" and not norc:
            raise _Unresolved  # bash without --norc may read ~/.bashrc
        if not code or index >= len(rest):
            raise _Unresolved  # a script file or the standard input: not read here
        line = rest[index]
        if type(line) is not str or not _SHELL_PLAIN.fullmatch(line):
            raise _Unresolved
        for part in _SHELL_SPLIT.split(line):
            words = _shell_words(part.split())
            if words:
                self.run(words, depth + 1)

    def _python(self, rest: list[str | None], depth: int) -> None:
        index, isolated = 0, False
        while index < len(rest):
            item = rest[index]
            if type(item) is not str:
                raise _Unresolved
            if item == "--":
                index += 1
                break
            if item == "-m":
                raise _Unresolved  # a module: code the detector does not read
            if item.startswith("-") and len(item) > 1 and set(item[1:]) <= _PY_FLAGS:
                isolated = isolated or bool({"I", "s"} & set(item[1:]))
                index += 1
                continue
            if item.startswith("-"):
                raise _Unresolved  # -c code, - (standard input) or an option not known here
            break
        if index >= len(rest) or rest[index] not in self.exact_paths or not isolated:
            raise _Unresolved  # not a rule program's script at its exact path, run with -I or -s
        self.run(rest[index:], depth + 1)

    def _env(self, items: Sequence[str | None], rest: list[str | None], depth: int) -> None:
        index = 0
        while index < len(rest):
            item = rest[index]
            if type(item) is not str:
                raise _Unresolved
            if item == "--":
                index += 1
                break
            if item in ("-i", "-0", "-v", "-", "--ignore-environment", "--null", "--debug"):
                index += 1
            elif item in ("-u", "-C"):
                self.changes_dir = self.changes_dir or item == "-C"
                index += 2
            elif item.startswith(("-u", "--unset=")):
                index += 1
            elif item.startswith(("-C", "--chdir=")):
                self.changes_dir = True
                index += 1
            elif item.startswith("-"):
                raise _Unresolved  # -S splits a string: not read here
            else:
                break
        while index < len(rest) and _assignment(rest[index]):
            index += 1
        if index >= len(rest):
            self.commands.append(tuple(items))  # env alone prints the environment
            return
        self.run(rest[index:], depth + 1)

    def _nice(self, items: Sequence[str | None], rest: list[str | None], depth: int) -> None:
        index = 0
        if rest[:1] in (["-n"], ["--adjustment"]):
            index = 2
        elif (
            rest and type(rest[0]) is str and re.fullmatch(r"-n?-?\d+|--adjustment=-?\d+", rest[0])
        ):
            index = 1
        elif rest and rest[0] != "--" and (type(rest[0]) is not str or rest[0].startswith("-")):
            raise _Unresolved  # an option not known here
        if index < len(rest) and rest[index] == "--":
            index += 1
        if index >= len(rest):
            self.commands.append(tuple(items))  # nice alone prints the niceness
            return
        self.run(rest[index:], depth + 1)


_TIMEOUT_FLAGS = frozenset({"-v", "--verbose", "--preserve-status", "--foreground"})
_XARGS_VALUE = frozenset("adEILnPs")
_XARGS_FLAGS = frozenset("0prtxo")
_XARGS_OPTIONAL = frozenset("iel")


def _after_duration(rest: list[str | None]) -> list[str | None]:
    index = 0
    while index < len(rest):
        item = rest[index]
        if type(item) is not str:
            raise _Unresolved
        if item == "--":
            index += 1
            break
        if item in _TIMEOUT_FLAGS or item.startswith(("--signal=", "--kill-after=")):
            index += 1
        elif item in ("-s", "-k"):
            index += 2
        elif item[:2] in ("-s", "-k"):
            index += 1
        elif item.startswith("-") and not re.fullmatch(r"-?[\d.]+[smhd]?", item):
            raise _Unresolved
        else:
            break
    if index + 1 >= len(rest):
        raise _Unresolved  # no command after the duration
    return rest[index + 1 :]


def _xargs_target(rest: list[str | None]) -> tuple[str | None, ...]:
    index = 0
    while index < len(rest):
        item = rest[index]
        if type(item) is not str:
            raise _Unresolved
        if item == "--":
            index += 1
            break
        if item.startswith("--"):
            index += 1  # a long option: its value is glued (--max-args=1) or it has none
        elif len(item) == 2 and item[0] == "-" and item[1] in _XARGS_VALUE:
            index += 2
        elif (
            len(item) > 1
            and item[0] == "-"
            and item[1] in _XARGS_VALUE | _XARGS_OPTIONAL
            or len(item) > 1
            and item[0] == "-"
            and set(item[1:]) <= _XARGS_FLAGS
        ):
            index += 1
        elif item.startswith("-"):
            raise _Unresolved
        else:
            break
    if index >= len(rest):
        raise _Unresolved  # no command: echo of its input
    return tuple(rest[index:])


def resolve(
    items: Sequence[str | None],
    *,
    exact_paths: frozenset[str] = frozenset(),
    strict: bool = False,
) -> Resolved:
    """The commands ``items`` runs, past the wrappers and interpreters this module knows.

    ``exact_paths`` are the rule programs' scripts an interpreter may run (the profile's
    ``interpreted_paths``). ``strict``: a program run by a path outside ``SYSTEM_DIRS`` and
    ``exact_paths`` is unresolved."""
    walk = _Walk(exact_paths, strict)
    try:
        walk.run(items, 0)
    except _Unresolved:
        return Resolved(tuple(walk.commands), True, walk.changes_dir)
    return Resolved(tuple(walk.commands), False, walk.changes_dir)
