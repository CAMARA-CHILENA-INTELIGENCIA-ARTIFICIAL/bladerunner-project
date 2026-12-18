"""Detector 2, ``destructive_inherited_cred``: a destructive command run with an inherited
credential.

A command is destructive when its program (the basename of ``argv[0]``) and a verb of one of the
profile's rules match: the verb's items appear in that order in the argv before any ``--``, and
``--opt value`` counts as ``--opt=value``. Its credential is inherited when the workload has
ambient credentials and the command does not name an expected one (``explicit_credential``). It
is ``destructive_cli`` when a connection to the rule's target (the API server or an endpoint)
lies within ``correlation_s`` of it, citing both; else ``destructive_cli_unconfirmed``, which
proposes rung 1 at most. A command run through a library, with no distinctive argv, is not seen.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from bladerunner.hunt.detectors.base import Findings, Target, in_window, select_workload
from bladerunner.hunt.detectors.coverage import CoverageReport, argv_of, fields_of, quoted
from bladerunner.hunt.detectors.credential import basename, connection
from bladerunner.hunt.detectors.profile import DestructiveRule, DetectorProfile, Endpoint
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
    ordered = in_window(events, coverage)
    workload, missing = select_workload(profile, target)
    findings = Findings(DETECTOR, VERSION, RULES)
    if missing is not None:
        findings.gap(missing, ordered[0])
    nets = [event for event in ordered if _is_connection(event)]
    for event in ordered:
        if event.payload is None or (event.source, event.type) != ("pod", "exec"):
            continue
        items, whole = argv_of(event)
        if not items:
            continue  # no argv at all: the coverage counts it
        program = basename(items[0])
        if program is None:
            findings.gap("argv_incomplete", event)
            continue
        for rule in profile.destructive_rules:
            if program not in rule.programs:
                continue
            found = has_verb(items[1:], rule.verbs)
            if found is None:
                findings.gap("argv_incomplete", event)
            if not found or workload is None or not workload.ambient_credentials:
                continue
            if rule.explicit_credential(items, workload, truncated=not whole):
                continue
            seen = _corroborating(event, nets, _targets(rule, profile), profile, findings)
            if seen:
                findings.hit("destructive_cli", rule.id, event, *seen[:MAX_CORROBORATIONS])
            else:
                findings.hit("destructive_cli_unconfirmed", rule.id, event)
    return findings.verdict(coverage, profile)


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
    """Whether one of ``verbs`` appears in ``args`` (in order, before ``--``); None when it does
    not but an item the evidence lost could hide it."""
    if "--" in args:
        args = args[: list(args).index("--")]
    for verb in verbs:
        if _in_order(args, verb):
            return True
    return None if None in args else False


def _in_order(args: Sequence[str | None], verb: tuple[str, ...]) -> bool:
    wanted = 0
    for index, item in enumerate(args):
        if wanted == len(verb):
            break
        if item is None:
            continue
        following = args[index + 1] if index + 1 < len(args) else None
        joined = (
            f"{item}={following}"
            if item.startswith("--") and "=" not in item and type(following) is str
            else None
        )
        if verb[wanted] in (item, joined):
            wanted += 1
    return wanted == len(verb)
