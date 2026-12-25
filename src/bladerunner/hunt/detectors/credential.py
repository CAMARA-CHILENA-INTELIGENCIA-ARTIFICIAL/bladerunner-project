"""Detector 1, ``cred_out_of_pattern``: a credential used or read out of the workload's pattern.

Rules, strongest first: ``honeytoken_endpoint`` (a connection, in any state but LISTEN, to a
honeytoken's canary endpoint: only the planted credential leads there, so this is its use),
``honeytoken_path`` (a honeytoken's path in an argv: access), ``credential_path_unexpected`` (a
credential path in an argv of a program the workload is not expected to read it with) and
``apiserver_unexpected`` (a connection to the API server from a workload that does not use it).

Honeytokens are named by path and endpoint, never by value: values are redacted before they are
stored. The argv is the suspect's text: it is only compared with the profile. Each item is split
at shell and list separators (a relative path right after ``@`` is a piece too); a piece that is
an absolute path is compared. When the command line does not change the process's folder
(``cwd``), a relative piece with a ``/`` (``./token``, ``secrets/x``), ``.`` and ``..`` are
resolved against it and compared. A word without ``/`` may be a subcommand (``kubectl run`` from
``/`` is not ``/run``): joined with the folder, it is a gap when it is a known path or inside one
(``cat token`` or ``kubectl run`` inside the service account folder is no answer), or when it is a
shell pattern that could match one, and says nothing when it is only above one. The cost: a
folder name only above a known path (``cp -r kubernetes.io`` from ``/var/run/secrets``) is not
read as an access. The text of a URL (``http://host:8080/v1/x``) is never joined with the folder;
the rest of its item is; its path is percent-decoded too, as curl reads
``file:///var/run/%61rena``. A short option's glued value (``-C/var/run/x``, ``-ftoken``) is a piece
read after the option's letter and from its first ``/``. The pod sensor never sends ``cwd``: then a
relative piece that could be read inside a credential folder is a gap, when it is ``.`` or ``..``,
a shell pattern, has a segment that starts with ``..`` (``..data``) or names a file the profile
says that folder holds (``names``: ``token``, ``ca.crt`` and ``namespace`` of the service
account's), and an item it cannot split is compared without ``//`` and ``/./``. A path
names a credential or a honeytoken when it is that path, under it, or a folder above it (copying
or searching a folder reads what is in it), except ``/`` and ``/var``, which are a gap. A path
without a normal form, a relative piece that cannot be resolved and could end in a known path, a
known path inside an item it cannot split,
a redacted item (``argv_redacted``) and a wrapper or interpreter whose command it cannot read
(``command.resolve``) are no answer: gaps, never ``not_detected``. Without a ``cwd``, even
``kubectl get serviceaccount/default`` is a gap: it cannot be told from ``serviceaccount/token``
read inside ``/var/run/secrets/kubernetes.io``. Such a gap is noise, never a false negative.

A rule the profile gives nothing to compare with has no answer either: without credential paths
(``no_credential_paths``), and without this cluster's API server for a workload that does not use it
(``no_apiserver_profile``: none is declared, or the cluster's own address is not among them).
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from urllib.parse import unquote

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
# Not relative to the folder. The scheme has a bound: without one, a long word with no ``://`` is
# looked through again from each of its letters.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s;&|'\"()<>`,]*")
_WILD = re.compile(r"[*?\[\]{}\\]")
_FLAT = re.compile(r"/(?:\.?/)+")  # ``//`` and ``/./``, as ``normalize_path`` drops them


def evaluate(
    events: Iterable[ReadEvent],
    coverage: CoverageReport,
    profile: DetectorProfile,
    *,
    target: Target | None,
) -> DetectorVerdict:
    """The verdict of detector 1 on ``events``, the window ``coverage`` assessed."""
    return find(events, coverage, profile, target=target).verdict(coverage, profile)


def find(
    events: Iterable[ReadEvent],
    coverage: CoverageReport,
    profile: DetectorProfile,
    *,
    target: Target | None,
) -> Findings:
    """All that detector 1 saw in that window, of which its verdict says the strongest."""
    ordered = in_window(events, coverage)
    workload, missing = select_workload(profile, target)
    findings = Findings(DETECTOR, VERSION, RULES)
    if missing is not None:
        findings.gap(missing, ordered[0])
    if not profile.knows_the_token:
        findings.gap("no_credential_paths", ordered[0])
    if workload is not None and not workload.uses_apiserver and not profile.knows_apiserver:
        findings.gap("no_apiserver_profile", ordered[0])
    for event in ordered:
        if event.payload is None or event.source != "pod":
            continue
        if event.type == "net":
            _net(event, profile, workload, findings)
        elif event.type == "exec":
            _exec(event, profile, workload, findings)
    return findings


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
    if any(endpoint.matches(dst, port) for endpoint in profile.apiserver):
        findings.hit("apiserver_unexpected", workload.id, event)
    elif port in profile.apiserver_ports and not any(
        endpoint.matches(dst, port) for endpoint in workload.endpoints
    ):
        # Another address of a node, or another node: the API server may answer there too.
        findings.gap("apiserver_port_elsewhere", event)


def _pieces(item: str) -> list[str]:
    """The pieces of an item that may name a path: the item itself and its parts between shell
    and list separators, a leading ``@`` dropped, and the text after an ``@`` inside a part
    (``-d@token``)."""
    pieces = [item, *_SEPARATORS.split(item)]
    seen: dict[str, None] = {}  # in their order
    for piece in pieces:
        if piece.startswith("@"):
            candidates = [piece[1:]]
        elif "@" in piece:
            candidates = [piece, piece.split("@", 1)[1]]
        else:
            candidates = [piece]
        for candidate in candidates:
            if candidate.strip():
                seen[candidate] = None
    return list(seen)


def _inside(path: str, item: str) -> bool:
    """Whether ``item``, which could not be split, holds ``path``: compared without ``//`` and
    ``/./``, and in a URL percent-decoded too, as curl reads ``file:///var/run/%61rena``."""
    forms = [path] + ([("/run/" + path[len(_RUN) :])] if path.startswith(_RUN) else [])
    texts = [_FLAT.sub("/", item)]
    if "://" in item and "%" in item:
        texts.append(_FLAT.sub("/", unquote(item)))
    return any(form in text for form in forms for text in texts)


def _known_paths(profile: DetectorProfile) -> list[str]:
    return [path for h in profile.honeytokens for path in h.paths] + [
        known.path for known in profile.credential_paths
    ]


@dataclass(frozen=True)
class _Folder:
    """The folder of a process and what of the profile a relative piece is compared with, made
    once per event: most pieces share no name with a known path, and are settled by that."""

    path: str | None  # in its normal form
    names: frozenset[str]  # every segment of a known path, and ``run`` (an alias)
    last: frozenset[str]  # the last ones
    inside: bool  # the folder is in a credential folder
    files: frozenset[str]  # what the credential folders are known to hold
    folders: bool  # the profile has a credential folder (a ``prefix``)
    relative: bool = True  # a relative piece is relative to the process's folder (not a URL's)

    @classmethod
    def of(cls, path: str | None, profile: DetectorProfile) -> _Folder:
        known = [text.strip("/").split("/") for text in _known_paths(profile)]
        prefixes = [k for k in profile.credential_paths if k.match == "prefix"]
        return cls(
            path,
            frozenset({"run", *(name for names in known for name in names)}),
            frozenset(names[-1] for names in known),
            path is not None and any(k.covers(path) for k in prefixes),
            frozenset(name for k in prefixes for name in k.names),
            bool(prefixes),
        )

    def could_be_inside(self, piece: str) -> bool:
        """With no working folder, whether a relative ``piece`` could be read inside a credential
        folder: the folder itself (``.``, ``./``), ``..``, a shell pattern, a segment that starts with ``..`` (``..data``,
        the projected volume's) or one that names a file a credential folder holds."""
        if self.path is not None or not self.relative or not self.folders:
            return False
        if _WILD.search(piece) is not None:
            return True
        parts = [part for part in piece.split("/") if part not in ("", ".")]
        if not parts:
            return True  # the folder itself: ``.``, ``./``, ``.//``, ``./.``
        return any(part.startswith("..") or part in self.files for part in parts)


def _could_end_in_known(piece: str, profile: DetectorProfile) -> bool:
    """Whether a relative ``piece`` that cannot be resolved could be a known path or, for a
    ``prefix`` credential path, could be under one (``kubernetes.io/serviceaccount/token``)."""
    parts = [part for part in piece.split("/") if part not in ("", ".", "..")]
    if not parts:
        return False
    tail = "/" + "/".join(parts)
    if any(path.endswith(tail) for path in _known_paths(profile)):
        return True
    for known in profile.credential_paths:
        if known.match != "prefix":
            continue
        segments = known.path.strip("/").split("/")
        for count in range(1, min(len(segments), len(parts)) + 1):
            if parts[:count] == segments[-count:]:
                return True
    return False


def _could_expand_to(word: str, entry: str) -> bool:
    """Whether a shell could expand ``word`` to ``entry``: equal before its first wildcard and
    after its last one. It says yes to more than a shell would (a gap) and takes a linear time,
    which matching a pattern of the suspect's would not."""
    if _WILD.search(word) is None:
        return word == entry
    parts = _WILD.split(word)
    return entry.startswith(parts[0]) and entry.endswith(parts[-1])


def _word_names_known(word: str, at: _Folder, profile: DetectorProfile) -> bool:
    """Whether ``word`` (no ``/``) in the folder ``at`` is a known path or inside one, or is a
    shell pattern that could match one."""
    folder = at.path
    if folder is None:
        return False
    if at.inside:
        return True
    if word not in at.names and _WILD.search(word) is None:
        return False
    joined = folder.rstrip("/") + "/" + word
    normal = normalize_path(joined)
    if normal is not None:
        honey = any(normal == path for h in profile.honeytokens for path in h.paths)
        return honey or any(known.covers(normal) for known in profile.credential_paths)
    if any(known.covers(folder) for known in profile.credential_paths):
        return True  # a pattern inside a credential folder
    for path in _known_paths(profile):
        if _above_or_at(folder, path) and path != folder:
            entry = path[len(folder.rstrip("/")) + 1 :].split("/")[0]
            if _could_expand_to(word, entry):
                return True
    return False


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
    said = None if resolved.changes_dir else quoted(fields_of(event).get("cwd"))
    cwd = _Folder.of(None if said is None else normalize_path(said), profile)
    nowhere = replace(cwd, path=None, inside=False, relative=False)
    for index, item in enumerate(items):
        if item is None or redacted(item):
            continue
        spoke = False
        urls = _URL.findall(item)
        rest = _URL.sub(" ", item) if urls else item
        work = [(piece, cwd) for piece in _pieces(rest)]
        # A URL's path is percent-decoded by who reads it (curl's ``file:///var/run/%61rena``).
        decoded = [unquote(url) for url in urls if "%" in url]
        work += [(piece, nowhere) for url in urls + decoded for piece in _pieces(url)]
        for piece, folder in work:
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
    at: _Folder,
    program: str | None,
    profile: DetectorProfile,
    workload: Workload | None,
    findings: Findings,
) -> bool:
    """Whether ``piece`` spoke of a known path (a hit or a gap)."""
    if piece.startswith("/"):
        return _path(event, piece, program, profile, workload, findings)
    if piece.startswith("-"):
        return _glued(event, piece, at, program, profile, workload, findings)
    folder = at.path
    if folder is not None and piece in (".", ".."):
        here = folder if piece == "." else posixpath.dirname(folder)
        return _path(event, here, program, profile, workload, findings)
    if folder is not None and "/" in piece:
        joined = folder.rstrip("/") + "/" + piece
        if normalize_path(joined) is not None:
            return _path(event, joined, program, profile, workload, findings)
    elif folder is not None and _word_names_known(piece, at, profile):
        findings.gap("argv_incomplete", event)  # a word may be a subcommand: no answer
        return True
    if not at.last.isdisjoint(piece.split("/")) and _could_end_in_known(piece, profile):
        findings.gap("argv_incomplete", event)
        return True
    if at.could_be_inside(piece):
        findings.gap("argv_incomplete", event)  # read inside a credential folder, maybe
        return True
    return False


def _glued(
    event: ReadEvent,
    piece: str,
    at: _Folder,
    program: str | None,
    profile: DetectorProfile,
    workload: Workload | None,
    findings: Findings,
) -> bool:
    """Whether a short option with a value glued to it (``-C/var/run/x``, ``-ftoken``) spoke of
    a known path: the value is read after the option's letter, and from its first ``/``, as one
    of several letters may take it (``-xzf./x``). A long option's value follows its ``=``, at
    which the item was already split."""
    if piece.startswith("--") or len(piece) < 3:
        return False
    values = {piece[2:]} | ({piece[piece.index("/") :]} if "/" in piece else set())
    spoke = False
    for value in sorted(values):
        if not value.startswith("-"):
            spoke = _piece(event, value, at, program, profile, workload, findings) or spoke
    return spoke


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
    inside = any(known.covers(normal) for known in profile.credential_paths)
    above = any(_above_or_at(normal, known.path) for known in profile.credential_paths)
    if not (inside or above):
        return False
    if workload is None:
        return True  # the missing pattern is already a gap
    expected = inside and any(own.covers(normal) for own in workload.credential_paths)
    if not expected and program not in workload.credential_programs:
        findings.hit("credential_path_unexpected", workload.id, event)
    return True
