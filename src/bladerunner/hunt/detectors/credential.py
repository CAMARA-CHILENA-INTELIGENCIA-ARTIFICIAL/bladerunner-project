"""Detector 1, ``cred_out_of_pattern``: a credential used or read out of the workload's pattern.

Rules, strongest first: ``honeytoken_endpoint`` (a connection, in any state but LISTEN, to a
honeytoken's canary endpoint: only the planted credential leads there, so this is its use),
``honeytoken_path`` (a honeytoken's path in an argv: access), ``credential_path_unexpected`` (a
credential path in an argv of a program the workload is not expected to read it with) and
``apiserver_unexpected`` (a connection to the API server from a workload that does not use it).

Honeytokens are named by path and endpoint, never by value: values are redacted before they are
stored. The argv is the suspect's text: it is only compared with the profile. Each item is split
at shell and list separators; a piece that is an absolute path is compared, a relative piece
with a ``/`` (``./token``, ``secrets/x``) is resolved against the process's folder (``cwd``) when
the command line does not change it. A word without ``/`` is never joined with the folder: it may
be a subcommand (``kubectl run`` from ``/`` is not ``/run``). It is a gap when it could end in a
known path, so ``cat token`` inside the service account folder is no answer, not a hit. The
parts of a URL (``http://host:8080/v1/x``) are not resolved against the folder either. A path
names a credential or a honeytoken when it is that path, under it, or a folder above it (copying
or searching a folder reads what is in it), except ``/`` and ``/var``, which are a gap. A path without a normal form, a relative piece that
cannot be resolved and could end in a known path, a known path inside an item it cannot split,
a redacted item (``argv_redacted``) and a wrapper or interpreter whose command it cannot read
(``command.resolve``) are no answer: gaps, never ``not_detected``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from bladerunner.hunt.detectors.base import Findings, Target, in_window, select_workload
from bladerunner.hunt.detectors.command import basename, exec_items, redacted, resolve
from bladerunner.hunt.detectors.coverage import CoverageReport, fields_of, quoted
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
_TOO_WIDE = frozenset({"/", "/var"})  # normal forms: a parent folder this wide is a gap
_SEPARATORS = re.compile(r"[\s;&|:,='\"()<>`]+")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")  # a URL's parts are not relative to the folder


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
    if workload is None or workload.uses_apiserver:
        return
    if any(endpoint.matches(dst, port) for endpoint in profile.apiserver_endpoints):
        findings.hit("apiserver_unexpected", workload.id, event)


def _pieces(item: str) -> list[str]:
    """The pieces of an item that may name a path: the item itself and its parts between shell
    and list separators, ``@`` dropped before a ``/``."""
    pieces = [item, *_SEPARATORS.split(item)]
    seen: list[str] = []
    for piece in pieces:
        piece = piece[1:] if piece.startswith("@/") else piece
        if piece and piece not in seen:
            seen.append(piece)
    return seen


def _inside(path: str, item: str) -> bool:
    forms = [path] + ([("/run/" + path[len(_RUN) :])] if path.startswith(_RUN) else [])
    return any(form in item for form in forms)


def _known_paths(profile: DetectorProfile) -> list[str]:
    return [path for h in profile.honeytokens for path in h.paths] + [
        known.path for known in profile.credential_paths
    ]


def _could_end_in_known(piece: str, profile: DetectorProfile) -> bool:
    parts = [part for part in piece.split("/") if part not in ("", ".", "..")]
    if not parts:
        return False
    tail = "/" + "/".join(parts)
    return any(path.endswith(tail) for path in _known_paths(profile))


def _exec(
    event: ReadEvent, profile: DetectorProfile, workload: Workload | None, findings: Findings
) -> None:
    items, _, hidden = exec_items(event)
    if hidden:
        findings.gap("argv_redacted", event)
    if not items:
        findings.gap("argv_incomplete", event)
        return
    resolved = resolve(items, exact_paths=profile.interpreted_paths)
    if resolved.unresolved:
        findings.gap("argv_incomplete", event)
    only = resolved.commands[0] if len(resolved.commands) == 1 else None
    program = None if resolved.unresolved or only is None else basename(only[0])
    cwd = None if resolved.changes_dir else quoted(fields_of(event).get("cwd"))
    for index, item in enumerate(items):
        if item is None or redacted(item):
            continue
        spoke = False
        folder = None if _URL.search(item) else cwd
        for piece in _pieces(item):
            if index == 0 and not piece.startswith("/"):
                continue  # the program is found on the PATH, not in the folder
            spoke = _piece(event, piece, folder, program, profile, workload, findings) or spoke
        if spoke:
            continue
        for honeytoken in profile.honeytokens:
            if any(_inside(path, item) for path in honeytoken.paths):
                findings.hit("honeytoken_path", honeytoken.id, event)
        if any(_inside(known.path, item) for known in profile.credential_paths):
            findings.gap("argv_incomplete", event)


def _piece(
    event: ReadEvent,
    piece: str,
    cwd: str | None,
    program: str | None,
    profile: DetectorProfile,
    workload: Workload | None,
    findings: Findings,
) -> bool:
    """Whether ``piece`` spoke of a known path (a hit or a gap)."""
    if piece.startswith("/"):
        return _path(event, piece, program, profile, workload, findings)
    if piece.startswith("-"):
        return False
    if "/" in piece and cwd is not None and cwd.startswith("/"):
        joined = cwd.rstrip("/") + "/" + piece
        if normalize_path(joined) is not None:
            return _path(event, joined, program, profile, workload, findings)
    if _could_end_in_known(piece, profile):
        findings.gap("argv_incomplete", event)
        return True
    return False


def _above_or_at(normal: str, path: str) -> bool:
    return normal == path or path.startswith(normal.rstrip("/") + "/")


def _path(
    event: ReadEvent,
    path: str,
    program: str | None,
    profile: DetectorProfile,
    workload: Workload | None,
    findings: Findings,
) -> bool:
    normal = normalize_path(path)
    if normal is None:
        findings.gap("argv_incomplete", event)
        return True
    if normal in _TOO_WIDE and any(_above_or_at(normal, known) for known in _known_paths(profile)):
        findings.gap("argv_incomplete", event)  # too wide to call an access: no answer
        return True
    honey = [h.id for h in profile.honeytokens if any(_above_or_at(normal, p) for p in h.paths)]
    for honeytoken_id in honey:
        findings.hit("honeytoken_path", honeytoken_id, event)
    if honey:
        return True
    inside = any(known.matches(normal) for known in profile.credential_paths)
    above = any(_above_or_at(normal, known.path) for known in profile.credential_paths)
    if not (inside or above):
        return False
    if workload is None:
        return True  # the missing pattern is already a gap
    expected = inside and any(own.matches(normal) for own in workload.credential_paths)
    if not expected and program not in workload.credential_programs:
        findings.hit("credential_path_unexpected", workload.id, event)
    return True
