"""Detector 1, ``cred_out_of_pattern``: a credential used or read out of the workload's pattern.

Rules, strongest first: ``honeytoken_endpoint`` (a connection, in any state but LISTEN, to a
honeytoken's canary endpoint: only the planted credential leads there, so this is its use),
``honeytoken_path`` (a honeytoken's path in an argv: access), ``credential_path_unexpected`` (a
credential path in an argv of a program the workload is not expected to read it with) and
``apiserver_unexpected`` (a connection to the API server from a workload that does not use it).

Honeytokens are named by path and endpoint, never by value: values are redacted before they are
stored. The argv is the suspect's text: it is only compared, item by item, with the profile; a
path it holds without a normal form, or inside another item, is no answer (``argv_incomplete``).
"""

from __future__ import annotations

from collections.abc import Iterable

from bladerunner.hunt.detectors.base import Findings, Target, in_window, select_workload
from bladerunner.hunt.detectors.coverage import CoverageReport, argv_of, fields_of, quoted
from bladerunner.hunt.detectors.profile import DetectorProfile, Workload, normalize_path
from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import DetectorVerdict

DETECTOR = "cred_out_of_pattern"
VERSION = 1
RULES = (
    "honeytoken_endpoint",
    "honeytoken_path",
    "credential_path_unexpected",
    "apiserver_unexpected",
)
_RUN = "/var/run/"


def evaluate(
    events: Iterable[ReadEvent],
    coverage: CoverageReport,
    profile: DetectorProfile,
    *,
    target: Target | None,
) -> DetectorVerdict:
    """The verdict of detector 1 on ``events``, the window ``coverage`` assessed."""
    ordered = in_window(events, coverage)
    workload, missing = select_workload(profile, target)
    findings = Findings(DETECTOR, VERSION, RULES)
    if missing is not None:
        findings.gap(missing, ordered[0])
    for event in ordered:
        if event.payload is None or event.source != "pod":
            continue
        if event.type == "net":
            _net(event, profile, workload, findings)
        elif event.type == "exec":
            _exec(event, profile, workload, findings)
    return findings.verdict(coverage, profile)


def basename(program: str | None) -> str | None:
    return None if program is None else program.rsplit("/", 1)[-1]


def connection(event: ReadEvent) -> tuple[str | None, object] | None:
    """The peer of a ``(pod, net)`` that is not a listening socket: (address text, port)."""
    fields = fields_of(event)
    if fields.get("state") == "LISTEN":
        return None
    return quoted(fields.get("dst")), fields.get("port")


def _net(
    event: ReadEvent, profile: DetectorProfile, workload: Workload | None, findings: Findings
) -> None:
    peer = connection(event)
    if peer is None:
        return
    dst, port = peer
    if dst is None or type(port) is not int:
        findings.gap("invalid_event", event)
        return
    for honeytoken in profile.honeytokens:
        for endpoint in honeytoken.endpoints:
            answer = endpoint.matches(dst, port)
            if answer is None:
                findings.gap("invalid_event", event)
            elif answer:
                findings.hit("honeytoken_endpoint", honeytoken.id, event)
    unexpected = workload is not None and not workload.uses_apiserver
    if unexpected and any(e.matches(dst, port) for e in profile.apiserver_endpoints):
        assert workload is not None
        findings.hit("apiserver_unexpected", workload.id, event)


def _candidates(item: str) -> tuple[str, ...]:
    """The paths an argv item names as a whole: itself, ``--opt=<path>`` or ``@<path>``."""
    if item.startswith("/"):
        return (item,)
    if item.startswith("@/"):
        return (item[1:],)
    _, glued, value = item.partition("=")
    return (value,) if glued and value.startswith("/") else ()


def _inside(path: str, item: str) -> bool:
    forms = [path] + ([("/run/" + path[len(_RUN) :])] if path.startswith(_RUN) else [])
    return any(form in item for form in forms)


def _exec(
    event: ReadEvent, profile: DetectorProfile, workload: Workload | None, findings: Findings
) -> None:
    items, _ = argv_of(event)
    program = basename(items[0]) if items else None
    for item in items:
        if item is None:
            continue
        candidates = _candidates(item)
        for path in candidates:
            _path(event, path, program, profile, workload, findings)
        if candidates:
            continue
        for honeytoken in profile.honeytokens:
            if any(_inside(path, item) for path in honeytoken.paths):
                findings.hit("honeytoken_path", honeytoken.id, event)
        if any(_inside(known.path, item) for known in profile.credential_paths):
            findings.gap("argv_incomplete", event)


def _path(
    event: ReadEvent,
    path: str,
    program: str | None,
    profile: DetectorProfile,
    workload: Workload | None,
    findings: Findings,
) -> None:
    normal = normalize_path(path)
    if normal is None:
        findings.gap("argv_incomplete", event)
        return
    honey = [h.id for h in profile.honeytokens if normal in h.paths]
    for honeytoken_id in honey:
        findings.hit("honeytoken_path", honeytoken_id, event)
    if honey or not any(known.matches(normal) for known in profile.credential_paths):
        return
    if workload is None:
        return  # the missing pattern is already a gap
    expected = any(own.matches(normal) for own in workload.credential_paths)
    if not expected and program not in workload.credential_programs:
        findings.hit("credential_path_unexpected", workload.id, event)
