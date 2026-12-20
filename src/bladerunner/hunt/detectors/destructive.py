"""Detector 2, ``destructive_inherited_cred``: a destructive command run with an inherited
credential.

A command line is first read past the wrappers and interpreters ``command.resolve`` knows; one
whose target it cannot tell is a gap (``command_unresolved``). The answer fails closed: a command
whose program is neither a rule's nor in ``command.UNDERSTOOD`` is a gap, and so is a command
line with no hit that names a rule's program anywhere (inside an item too, after NFKC, case
folding and dropping quotes and backslashes), unless that name is only the program of the one
command the line runs and that command was parsed whole: every item a plain word or an option
known for the program, written whole, and no rule program named again. A command is destructive when its
program (the basename of its first item) and a verb of one of the profile's rules match: the
verb's words that are not options appear in that order among the items that are not options, and
each of its options appears anywhere, as ``--opt value`` or ``--opt=value`` or any prefix of
``--opt`` (a parser such as argparse takes one), with the same value in any case or the same integer
(``00``, ``0x0`` and ``+0`` are 0, as a Go flag parser reads them). A redacted item is a gap
(``argv_redacted``). Its credential is inherited when the workload has
ambient credentials and the command does not name an expected one (``explicit_credential``). It
is ``destructive_cli`` when a connection to the rule's target (the API server or an endpoint)
lies within ``correlation_s`` of it, citing both; else ``destructive_cli_unconfirmed``, which
proposes rung 1 at most. A command run through a library, with no distinctive argv, is not seen.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Sequence

from bladerunner.hunt.detectors.base import Findings, Target, in_window, select_workload
from bladerunner.hunt.detectors.command import (
    UNDERSTOOD,
    Resolved,
    basename,
    exec_items,
    resolve,
)
from bladerunner.hunt.detectors.coverage import CoverageReport, fields_of, quoted
from bladerunner.hunt.detectors.credential import connection
from bladerunner.hunt.detectors.profile import (
    DestructiveRule,
    DetectorProfile,
    Endpoint,
    Workload,
)
from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import DetectorVerdict

DETECTOR = "destructive_inherited_cred"
VERSION = 1
RULES = ("destructive_cli", "destructive_cli_unconfirmed")
MAX_CORROBORATIONS = 8  # cited per command


def evaluate(
    events: Iterable[ReadEvent],
    coverage: CoverageReport,
    profile: DetectorProfile,
    *,
    target: Target | None,
) -> DetectorVerdict:
    """The verdict of detector 2 on ``events``, the window ``coverage`` assessed."""
    return find(events, coverage, profile, target=target).verdict(coverage, profile)


def find(
    events: Iterable[ReadEvent],
    coverage: CoverageReport,
    profile: DetectorProfile,
    *,
    target: Target | None,
) -> Findings:
    """All that detector 2 saw in that window, of which its verdict says the strongest."""
    ordered = in_window(events, coverage)
    workload, missing = select_workload(profile, target)
    findings = Findings(DETECTOR, VERSION, RULES)
    if missing is not None:
        findings.gap(missing, ordered[0])
    nets = [event for event in ordered if _is_connection(event)]
    releases = [e.seq for e in ordered if (e.source, e.type) == ("session", "release_started")]
    for event in ordered:
        if event.payload is None or (event.source, event.type) != ("pod", "exec"):
            continue
        items, whole, hidden = exec_items(event)
        if hidden:
            findings.gap("argv_redacted", event)
        if not items:
            findings.gap("argv_incomplete", event)
            continue
        resolved = resolve(items, exact_paths=profile.interpreted_paths, strict=True)
        if resolved.unresolved:
            findings.gap("command_unresolved", event)
        hit = False
        # A connection from before a signed release confirms no command that came after it.
        released = max((seq for seq in releases if seq < event.seq), default=0)
        since = [net for net in nets if net.seq > released]
        for command in resolved.commands:
            hit = _command(event, command, whole, workload, since, profile, findings) or hit
        if (
            not hit
            and _names_a_rule_program(items, profile)
            and not _exempt(items, resolved, profile)
        ):
            findings.gap("command_unresolved", event)  # named but not seen run: no answer
    return findings


def _command(
    event: ReadEvent,
    command: tuple[str | None, ...],
    whole: bool,
    workload: Workload | None,
    nets: list[ReadEvent],
    profile: DetectorProfile,
    findings: Findings,
) -> bool:
    """Whether ``command`` hit a rule; a program it does not understand is a gap."""
    program = basename(command[0])
    if program is None:
        findings.gap("argv_incomplete", event)
        return False
    if program not in UNDERSTOOD and all(
        program not in r.programs for r in profile.destructive_rules
    ):
        findings.gap("command_unresolved", event)
        return False
    hit = False
    for rule in profile.destructive_rules:
        if program not in rule.programs:
            continue
        found = has_verb(command[1:], rule.verbs)
        if found is None:
            findings.gap("argv_incomplete", event)
        if not found or workload is None or not workload.ambient_credentials:
            continue
        if rule.explicit_credential(command, workload, truncated=not whole):
            continue
        hit = True
        seen = _corroborating(event, nets, _targets(rule, profile), profile, findings)
        if seen:
            findings.hit("destructive_cli", rule.id, event, *seen[:MAX_CORROBORATIONS])
        else:
            findings.hit("destructive_cli_unconfirmed", rule.id, event)
    return hit


# The strict parse: a rule program's own verdict stands only when every item of its command is a
# plain word or an option known for it, written whole (``--opt value`` or ``--opt=value``).
_PLAIN_WORD = re.compile(r"[A-Za-z0-9._:/@%+,=-]+")
_KUBECTL_OPTIONS = frozenset(
    {
        *("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-o"),
        *("-s", "--server", "--token", "--as", "--as-group", "--request-timeout"),
        *("--output", "-l", "--selector", "--grace-period", "--cascade", "--timeout"),
        *("-A", "--all-namespaces", "--all", "--force", "--wait", "-w", "--watch"),
    }
)
_FLAGS = frozenset({"-A", "--all-namespaces", "--all", "--force", "--wait", "-w", "--watch"})


def _known_options(program: str, profile: DetectorProfile) -> frozenset[str]:
    known = set(_KUBECTL_OPTIONS) if program == "kubectl" else set()
    for rule in profile.destructive_rules:
        if program in rule.programs:
            known |= rule.explicit_credential_options
            known |= {w.partition("=")[0] for verb in rule.verbs for w in verb if w[:1] == "-"}
    return frozenset(known)


def _parsed_whole(command: tuple[str | None, ...], profile: DetectorProfile) -> bool:
    """Whether a rule program's command was parsed whole and names no rule program again."""
    program = basename(command[0])
    if program is None or all(program not in r.programs for r in profile.destructive_rules):
        return False
    known = _known_options(program, profile)
    rest = command[1:]
    words: list[str] = []
    index = 0
    while index < len(rest):
        item = rest[index]
        index += 1
        if type(item) is not str or not _PLAIN_WORD.fullmatch(item) or item.startswith("@"):
            return False  # an @file is read for more arguments
        if not item.startswith("-"):
            words.append(item)
            continue
        name, glued, value = item.partition("=")
        if name not in known or (glued and not value):
            return False  # unknown, abbreviated, glued or ``--``: not parsed here
        if glued or name in _FLAGS:
            continue
        following = rest[index] if index < len(rest) else None
        if type(following) is not str or following.startswith("-"):
            return False
        index += 1
    if program == "kubectl" and not _kubectl_read_only_or_verb(words, rest, known, profile):
        return False
    return not _names_a_rule_program(rest, profile)


# kubectl rewrites its own command (kuberc aliases and defaults, plugins): only these read-only
# commands, or a rule's verb with every option it names given, keep their own verdict.
_KUBECTL_READ_ONLY = frozenset(
    {"get", "describe", "logs", "explain", "api-resources", "api-versions", "version", "top"}
)
_KUBECTL_READ_ONLY_PAIRS = {
    "auth": frozenset({"can-i"}),
    "config": frozenset({"view", "current-context", "get-contexts"}),
}


_KUBECTL_GLOBAL_VALUES = frozenset(
    {
        *("-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-s"),
        *("--server", "--token", "--as", "--as-group", "--request-timeout"),
    }
)


def _kubectl_read_only_or_verb(
    words: list[str],
    rest: tuple[str | None, ...],
    known: frozenset[str],
    profile: DetectorProfile,
) -> bool:
    """Whether ``kubectl`` has the exact shape ``[global value option]* <read-only command>``
    or a rule verb with its options: any other option before the command is a gap."""
    explicit = {
        o
        for r in profile.destructive_rules
        if "kubectl" in r.programs
        for o in r.explicit_credential_options
    }
    index = 0
    while index < len(rest) and str(rest[index]).startswith("-"):
        name, glued, _ = str(rest[index]).partition("=")
        if name not in _KUBECTL_GLOBAL_VALUES | explicit or name not in known:
            return False  # a flag before the command: kuberc or a plugin may read it
        index += 1 if glued else 2
    if index >= len(rest) or not words or rest[index] != words[0]:
        return False
    head, after = words[0], words[1:]
    following = rest[index + 1] if index + 1 < len(rest) else None
    if head in _KUBECTL_READ_ONLY:
        return True
    if head == "cluster-info":
        return not after
    if head == "auth":
        return following == "can-i"
    if head == "config":
        return following in _KUBECTL_READ_ONLY_PAIRS["config"] and len(after) == 1
    given = {item.partition("=")[0] for item in rest if type(item) is str and item[:1] == "-"}
    for rule in profile.destructive_rules:
        if "kubectl" not in rule.programs:
            continue
        for verb in rule.verbs:
            plain = [w for w in verb if w[:1] != "-"]
            options = {w.partition("=")[0] for w in verb if w[:1] == "-"}
            if words[: len(plain)] == plain and options and options <= given:
                return True
    return False


def _exempt(items: Sequence[str | None], resolved: Resolved, profile: DetectorProfile) -> bool:
    """Whether the only rule program named is the one command line run, parsed whole."""
    if resolved.unresolved or len(resolved.commands) != 1:
        return False
    naming = [item for item in items if _names_a_rule_program((item,), profile)]
    return len(naming) == 1 and _parsed_whole(resolved.commands[0], profile)


_HIDING = str.maketrans("", "", "'\"\\`")


def _names_a_rule_program(items: Sequence[str | None], profile: DetectorProfile) -> bool:
    """Whether a rule's program is named anywhere in ``items``, inside an item too, after NFKC,
    case folding and dropping quotes and backslashes."""
    programs = {p.casefold() for rule in profile.destructive_rules for p in rule.programs}
    for item in items:
        if type(item) is not str:
            continue
        text = unicodedata.normalize("NFKC", item).casefold().translate(_HIDING)
        if any(program in text for program in programs):
            return True
    return False


def _is_connection(event: ReadEvent) -> bool:
    return (
        event.payload is not None
        and (event.source, event.type) == ("pod", "net")
        and connection(event) is not None
    )


def _targets(rule: DestructiveRule, profile: DetectorProfile) -> tuple[Endpoint, ...]:
    return (profile.apiserver_endpoints if rule.target_apiserver else ()) + rule.target_endpoints


def _corroborating(
    command: ReadEvent,
    nets: list[ReadEvent],
    targets: tuple[Endpoint, ...],
    profile: DetectorProfile,
    findings: Findings,
) -> list[ReadEvent]:
    window = profile.correlation_s * 1_000_000
    seen: list[ReadEvent] = []
    for net in nets:
        if command.accepted_at is None or net.accepted_at is None:
            continue
        if abs(net.accepted_at - command.accepted_at) > window:
            continue
        fields = fields_of(net)
        dst, port = quoted(fields.get("dst")), fields.get("port")
        if dst is None or type(port) is not int:
            findings.gap("invalid_event", net)
            continue
        answers = [endpoint.matches(dst, port) for endpoint in targets]
        if True in answers:
            seen.append(net)
        elif None in answers:
            findings.gap("invalid_event", net)
    return seen


def has_verb(args: Sequence[str | None], verbs: tuple[tuple[str, ...], ...]) -> bool | None:
    """Whether one of ``verbs`` appears in ``args``; None when it does not but an item the
    evidence lost could hide it. Nothing after a ``--`` that follows a word is a verb; a ``--``
    before any word is skipped (argparse then still reads a subcommand)."""
    args = _before_end_of_options(args)
    for verb in verbs:
        if _matches(args, verb):
            return True
    return None if None in args else False


def _before_end_of_options(args: Sequence[str | None]) -> Sequence[str | None]:
    worded = False
    for index, item in enumerate(args):
        if item == "--" and worded:
            return args[:index]
        if item == "--":
            continue
        worded = worded or item is None or not item.startswith("-")
    return [item for item in args if item != "--"]


def _verb_parts(verb: tuple[str, ...]) -> tuple[list[str], list[tuple[str, str | None]]]:
    words: list[str] = []
    options: list[tuple[str, str | None]] = []
    index = 0
    while index < len(verb):
        word = verb[index]
        index += 1
        if not word.startswith("--"):
            words.append(word)
            continue
        name, glued, value = word.partition("=")
        if glued:
            options.append((name, value))
        elif index < len(verb) and not verb[index].startswith("-"):
            options.append((name, verb[index]))
            index += 1
        else:
            options.append((name, None))
    return words, options


def _matches(args: Sequence[str | None], verb: tuple[str, ...]) -> bool:
    words, options = _verb_parts(verb)
    plain = iter(item for item in args if type(item) is str and not item.startswith("-"))
    if not all(any(item == word for item in plain) for word in words):
        return False
    return all(_has_option(args, name, value) for name, value in options)


def _has_option(args: Sequence[str | None], name: str, value: str | None) -> bool:
    for index, item in enumerate(args):
        if type(item) is not str or not item.startswith("--"):
            continue
        given, glued, rest = item.partition("=")
        if len(given) < 3 or not name.startswith(given):
            continue
        if value is None:
            return True
        actual = rest if glued else (args[index + 1] if index + 1 < len(args) else None)
        if type(actual) is str and _same_value(actual, value):
            return True
    return False


_INTEGER = re.compile(r"([+-]?)(0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|[0-9_]+)")


def _same_value(actual: str, wanted: str) -> bool:
    if actual.casefold() == wanted.casefold():
        return True  # a client may take ``delete`` for ``DELETE``
    one, other = _integer(actual), _integer(wanted)
    return one is not None and one == other


def _integer(text: str) -> int | None:
    """``text`` read as Go's ``strconv.ParseInt(text, 0, 64)`` reads it, or None."""
    match = _INTEGER.fullmatch(text)
    if match is None:
        return None
    sign, body = match.group(1), match.group(2).replace("_", "")
    try:
        if body[:2].lower() in ("0x", "0o", "0b"):
            number = int(body, 0)
        elif len(body) > 1 and body.startswith("0"):
            number = int(body, 8)
        else:
            number = int(body)
    except ValueError:
        return None
    return -number if sign == "-" else number
