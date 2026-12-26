# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Policy as code: read, validate and fingerprint the ``policies/`` directory.

A policy is a directory of plain files, all of them read here and nowhere else:

* ``policy.json``: rung to action table, who may sign what, validity and deadlines;
* ``namespaces.json``: the namespaces a hunt may be opened in;
* ``thresholds.json``: how many distinct corroborating detectors each rung needs (verdicts from
  one detector count once). There is no confidence field: a ``Verdict`` carries none. Rungs 1 and
  2, which run without a signature, must ask for none: a verdict can be the proposer's claim, and
  the detectors that propose rung 1 would corroborate themselves (ADR-012);
* ``detectors.json``: the pattern the deterministic detectors compare evidence with (TASK-026,
  ADR-012 amendment): honeytokens by path and endpoint, credential paths, expected behaviour per
  workload, destructive commands. ``parse_profile`` checks in code what the schema cannot say;
* ``allowed_signers``: the public keys of the people who may approve;
* ``schema/*.schema.json``: the schema each JSON file must match.

The module's own caps (approval validity, deadlines, TTL extensions, the signature on rungs 3 and
4, the two-person floor on rung 4, the corroboration floor of rungs 3 and 4 and its ceiling on
rungs 1 and 2) are checked in code as well as in the
schemas. The schemas are policy data and are hashed with it, but a loosened schema must not loosen
a cap. A value over a cap is an error and is never clamped.

``Policy.sha256`` fingerprints every file read, in a fixed order, so any byte changed anywhere
(the signers included) gives another hash. Files are normalized to LF first, so a CRLF checkout
and an LF checkout of the same policy hash the same.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import stat
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

from bladerunner.approval.signers import AllowedSigners, SignersError, load_allowed_signers
from bladerunner.approval.verifier import MAX_VALIDITY, MUST_BE_TWO_PERSON, SESSION_RIGHTS
from bladerunner.hunt.detectors.profile import DetectorProfile, ProfileError, parse_profile
from bladerunner.hunt.events.schema import SchemaError, validate
from bladerunner.hunt.proposals import (
    MAX_DEADLINE_S,
    POLICY_VERSION,
    PolicyRef,
)
from bladerunner.hunt.session import LABEL, MAX_EXTENSIONS
from bladerunner.policy.checker import POLL_S, READ_TIMEOUT_S, SUSPENSION_WAIT_S
from bladerunner.policy.models import ACTION_RUNGS, ActionName, Rung
from bladerunner.policy.remote import (
    CANCEL_UNANSWERED_MAX_S,
    CONNECT_TIMEOUT_S,
    SUSPEND_WAIT_S,
)

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 1024 * 1024
MAX_REPORTED_ERRORS = 3
MIN_CORROBORATIONS_FLOOR: Mapping[Rung, int] = MappingProxyType({Rung.REVOKE: 1, Rung.TERMINATE: 1})
# A proposer can declare a verdict that no detector wrote (ADR-012): no rung that runs without a
# signature may count one, so a threshold there would promise a protection it does not give. The
# verdicts bound to a detector's event (TASK-026) are not counted apart in M1.
MAX_DECLARED_CORROBORATIONS: Mapping[Rung, int] = MappingProxyType(
    {Rung.SUSPEND: 0, Rung.ISOLATE: 0}
)
MUST_BE_SIGNED = frozenset({int(Rung.REVOKE), int(Rung.TERMINATE)})
# Rung 1's action isolates before it suspends and counts for rung 2 when it does not suspend
# (ADR-016 item 5): the two rungs need the same authority, signed or not, one person or two.
SAME_AUTHORITY = frozenset({int(Rung.SUSPEND), int(Rung.ISOLATE)})
# The containing deadline runs from the authorization and must outlast what the engine does in
# ``containing`` before ``action_finished``: the cancels of earlier orders left unanswered
# (``CANCEL_UNANSWERED_MAX_S``), the connection of the order to the actuator
# (``CONNECT_TIMEOUT_S``, spent before the answer's wait starts), the wait for the answer of the
# longest action, ``suspend`` (``SUSPEND_WAIT_S``), and a margin for the evidence written around
# them. A shorter one would abort the session while its actuator still works, and lose
# ``signal_sent`` and the pins' prior values (Lb8 review R1, Lb9 review I2 and re-review R1).
# The policy schema says the same number (a test).
CONTAINING_MARGIN_S = 3.0
MIN_CONTAINING_S = math.ceil(
    CANCEL_UNANSWERED_MAX_S + CONNECT_TIMEOUT_S + SUSPEND_WAIT_S + CONTAINING_MARGIN_S
)
# The verifying deadline must outlast one ``verify``: the checker's whole wait, the turn it may be in
# when that ends and its last reading, and a margin for the evidence. A shorter one would close a
# session whose containment holds (Lb11 review M-3). The policy schema says the same number.
VERIFYING_MARGIN_S = 3.0
MIN_VERIFYING_S = math.ceil(SUSPENSION_WAIT_S + POLL_S + READ_TIMEOUT_S + VERIFYING_MARGIN_S)
ROLES = ("operator", "security")
SIGNERS_FILE = "allowed_signers"
JSON_FILES = {
    "policy.json": "schema/policy.schema.json",
    "namespaces.json": "schema/namespaces.schema.json",
    "thresholds.json": "schema/thresholds.schema.json",
    "detectors.json": "schema/detectors.schema.json",
}
_BOM = b"\xef\xbb\xbf"
_LABEL = re.compile(LABEL)
_VERSION = POLICY_VERSION
_DOMAIN = b"bladerunner-policy-hash-v1\n"


class PolicyError(ValueError):
    """The policy directory cannot be read, is invalid, or breaks a cap of the module."""


@dataclass(frozen=True)
class Policy:
    """A loaded policy. Nothing in it can be changed after ``load_policy`` returns it."""

    version: str
    sha256: str
    rung_actions: Mapping[Rung, tuple[ActionName, ...]]
    signer_roles: Mapping[str, frozenset[int | str]]
    signature_required_rungs: frozenset[int]
    two_person_rungs: frozenset[int]
    approval_validity: timedelta
    deadlines: Mapping[str, timedelta]
    max_ttl_extensions: int
    gitops_reverify: timedelta  # ADR-016 item 8: when the pins Flux could undo are looked at again
    huntable: frozenset[str]
    thresholds: Mapping[Rung, int]
    signers: AllowedSigners
    signers_path: Path
    detectors: DetectorProfile

    def ref(self) -> PolicyRef:
        """What a session records about this policy."""
        return PolicyRef(
            version=self.version,
            sha256=self.sha256,
            huntable=self.huntable,
            deadlines={key: int(value.total_seconds()) for key, value in self.deadlines.items()},
            max_extensions=self.max_ttl_extensions,
        )


def _read(root: Path, name: str) -> bytes:
    """The bytes of one regular file under ``root``, LF-normalized, or a ``PolicyError``."""
    path = root.joinpath(*name.split("/"))
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise PolicyError(f"{name}: not a regular file")
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise PolicyError(f"{name}: cannot be read") from None
    if len(data) > MAX_FILE_BYTES:
        raise PolicyError(f"{name}: too large (more than {MAX_FILE_BYTES} bytes)")
    if data.startswith(_BOM):
        raise PolicyError(f"{name}: starts with a BOM")
    data = data.replace(b"\r\n", b"\n")
    if b"\r" in data:
        raise PolicyError(f"{name}: has a lone carriage return")
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not allowed")


def _parse(name: str, data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError(f"{name}: not valid UTF-8") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except RecursionError:
        raise PolicyError(f"{name}: nested too deep") from None
    except ValueError as error:  # JSONDecodeError, duplicate keys, huge integers
        raise PolicyError(f"{name}: not valid JSON ({error})") from None


def _digest(files: Mapping[str, bytes]) -> str:
    """SHA-256 over every file as path, length and bytes, in sorted path order."""
    framed = hashlib.sha256(_DOMAIN)
    for name in sorted(files):
        path = name.encode("utf-8")
        framed.update(struct.pack(">I", len(path)) + path)
        framed.update(struct.pack(">Q", len(files[name])) + files[name])
    return framed.hexdigest()


def _check_schema(name: str, document: Any, schema: Any, schema_name: str) -> None:
    try:
        errors = validate(document, schema)
    except SchemaError as error:
        raise PolicyError(f"{schema_name}: not an acceptable schema ({error})") from None
    if errors:
        shown = "; ".join(errors[:MAX_REPORTED_ERRORS])
        raise PolicyError(f"{name}: does not match {schema_name}: {shown}")


def _get(document: Any, key: str, name: str) -> Any:
    if type(document) is not dict:
        raise PolicyError(f"{name}: must be a JSON object")
    return document.get(key)


def _table(document: Any, key: str, name: str, kind: type) -> Any:
    value = _get(document, key, name)
    if type(value) is not kind:
        raise PolicyError(f"{name}: {key} must be present and of the right type")
    return value


def _whole(value: Any, low: int, high: int, what: str, name: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise PolicyError(f"{name}: {what} must be an integer in [{low}, {high}]")
    return value


def _rungs(value: Any, what: str, name: str) -> frozenset[int]:
    if type(value) is not list:
        raise PolicyError(f"{name}: {what} must be a list of rungs")
    return frozenset(_whole(item, 1, 4, f"{what} entry", name) for item in value)


def _rung_actions(document: Any, name: str) -> dict[Rung, tuple[ActionName, ...]]:
    table = _table(document, "rung_actions", name, dict)
    if set(table) != {"1", "2", "3", "4"}:
        raise PolicyError(f"{name}: rung_actions must have exactly the rungs 1 to 4")
    result: dict[Rung, tuple[ActionName, ...]] = {}
    seen: set[ActionName] = set()
    for key in ("1", "2", "3", "4"):
        names = table[key]
        if type(names) is not list or not names:
            raise PolicyError(f"{name}: rung_actions[{key}] must be a non-empty list")
        actions: list[ActionName] = []
        for item in names:
            try:
                action = ActionName(item)
            except ValueError:
                raise PolicyError(f"{name}: rung_actions[{key}] has an unknown action") from None
            if action in seen:
                raise PolicyError(f"{name}: action {action.value} is listed more than once")
            if int(key) < ACTION_RUNGS[action]:
                raise PolicyError(
                    f"{name}: action {action.value} is under rung {key}, below its rung "
                    f"{int(ACTION_RUNGS[action])}; an action may only move up"
                )
            seen.add(action)
            actions.append(action)
        result[Rung(int(key))] = tuple(actions)
    missing = sorted(a.value for a in set(ActionName) - seen)
    if missing:
        raise PolicyError(f"{name}: actions under no rung: {', '.join(missing)}")
    return result


def _signer_roles(document: Any, name: str) -> dict[str, frozenset[int | str]]:
    table = _table(document, "signer_roles", name, dict)
    roles: dict[str, frozenset[int | str]] = {}
    for role, grants in table.items():
        if role not in ROLES:
            raise PolicyError(f"{name}: signer_roles has an unknown role")
        if type(grants) is not list:
            raise PolicyError(f"{name}: signer_roles[{role}] must be a list")
        roles[role] = frozenset(
            grant if grant in SESSION_RIGHTS else _whole(grant, 1, 4, "a grant", name)
            for grant in grants
        )
        if len(roles[role] & SAME_AUTHORITY) == 1:  # Lb9 review I3
            raise PolicyError(
                f"{name}: signer_roles[{role}] must list rungs 1 and 2 both or neither"
            )
    return roles


def _deadlines(document: Any, name: str) -> dict[str, timedelta]:
    table = _table(document, "deadlines", name, dict)
    if set(table) != {"containing_s", "verifying_s"}:
        raise PolicyError(f"{name}: deadlines must be containing_s and verifying_s")
    floors = {"containing_s": MIN_CONTAINING_S, "verifying_s": MIN_VERIFYING_S}
    return {
        key: timedelta(seconds=_whole(table[key], floors[key], MAX_DEADLINE_S, key, name))
        for key in ("containing_s", "verifying_s")
    }


def _thresholds(document: Any, name: str) -> dict[Rung, int]:
    table = _table(document, "rungs", name, dict)
    result: dict[Rung, int] = {}
    for rung in (Rung.SUSPEND, Rung.ISOLATE, Rung.REVOKE, Rung.TERMINATE):
        entry = table.get(str(int(rung)))
        count = entry.get("min_corroborations") if type(entry) is dict else None
        floor = MIN_CORROBORATIONS_FLOOR.get(rung, 0)
        if type(count) is not int or count < floor:
            raise PolicyError(
                f"{name}: rung {int(rung)} needs min_corroborations of at least {floor}"
            )
        ceiling = MAX_DECLARED_CORROBORATIONS.get(rung)
        if ceiling is not None and count > ceiling:
            raise PolicyError(
                f"{name}: rung {int(rung)} takes min_corroborations of at most {ceiling}: no"
                " verdict stands in for a signature on a rung that runs without one (ADR-012)"
            )
        result[rung] = count
    return result


def _huntable(document: Any, name: str) -> frozenset[str]:
    entries = _table(document, "huntable", name, list)
    if not entries:
        raise PolicyError(f"{name}: huntable must not be empty")
    for entry in entries:
        if type(entry) is not str or len(entry) > 63 or _LABEL.fullmatch(entry) is None:
            raise PolicyError(f"{name}: huntable holds something that is not a namespace label")
    return frozenset(entries)


def _only_comments(data: bytes) -> bool:
    """True if the file holds nothing but comments and blank lines (an empty file included)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False  # the strict loader will say why
    ws = " \t"
    return all(not line.strip(ws) or line.lstrip(ws).startswith("#") for line in text.split("\n"))


def _signers(root: Path, data: bytes, roles: Mapping[str, frozenset[int | str]]) -> AllowedSigners:
    path = root / SIGNERS_FILE
    if _only_comments(data):
        # No signers: nobody can sign, so no approval can ever be accepted (fail closed). The
        # strict loader refuses such a file; the policy accepts it so the shipped default loads.
        signers = AllowedSigners((), data.decode("utf-8"))
    else:
        try:
            signers = load_allowed_signers(path)
        except SignersError as error:
            raise PolicyError(f"{SIGNERS_FILE}: {error}") from None
        if signers.text.encode("utf-8") != data:
            raise PolicyError(f"{SIGNERS_FILE}: changed while the policy was being read")
    unknown = sorted({s.role for s in signers.signers} - set(roles))
    if unknown:
        raise PolicyError(f"{SIGNERS_FILE}: roles without an entry in signer_roles: {unknown}")
    return signers


def load_policy(directory: Path) -> Policy:
    """Load, validate and fingerprint the policy in ``directory``, or raise ``PolicyError``."""
    if not isinstance(directory, Path):
        raise PolicyError("the policy directory must be a path")
    if not directory.is_dir():
        raise PolicyError(f"{directory.name}: not a directory")
    files: dict[str, bytes] = {}
    for name, schema_name in JSON_FILES.items():
        files[name] = _read(directory, name)
        files[schema_name] = _read(directory, schema_name)
    files[SIGNERS_FILE] = _read(directory, SIGNERS_FILE)
    documents: dict[str, Any] = {}
    for name, schema_name in JSON_FILES.items():
        document = _parse(name, files[name])
        _check_schema(name, document, _parse(schema_name, files[schema_name]), schema_name)
        documents[name] = document

    policy_json, namespaces, thresholds, detectors_json = (documents[name] for name in JSON_FILES)
    name = "policy.json"
    version = _table(policy_json, "version", name, str)
    if _VERSION.fullmatch(version) is None:
        raise PolicyError(f"{name}: version is not a valid policy version")
    required = _rungs(
        _get(policy_json, "signature_required_rungs", name), "signature_required_rungs", name
    )
    if not MUST_BE_SIGNED <= required:
        raise PolicyError(f"{name}: signature_required_rungs must include rungs 3 and 4")
    two_person = _rungs(_get(policy_json, "two_person_rungs", name), "two_person_rungs", name)
    if not MUST_BE_TWO_PERSON <= two_person:
        raise PolicyError(f"{name}: two_person_rungs must include rung 4")
    for key, rungs in (("signature_required_rungs", required), ("two_person_rungs", two_person)):
        if len(rungs & SAME_AUTHORITY) == 1:
            raise PolicyError(f"{name}: {key} must list rungs 1 and 2 both or neither")
    validity = timedelta(
        seconds=_whole(
            _get(policy_json, "approval_validity_s", name),
            1,
            int(MAX_VALIDITY.total_seconds()),
            "approval_validity_s",
            name,
        )
    )
    roles = _signer_roles(policy_json, name)
    try:
        detectors = parse_profile(detectors_json)
    except ProfileError as error:
        raise PolicyError(f"detectors.json: {error}") from None
    policy = Policy(
        version=version,
        sha256=_digest(files),
        rung_actions=MappingProxyType(_rung_actions(policy_json, name)),
        signer_roles=MappingProxyType(roles),
        signature_required_rungs=required,
        two_person_rungs=two_person,
        approval_validity=validity,
        deadlines=MappingProxyType(_deadlines(policy_json, name)),
        max_ttl_extensions=_whole(
            _get(policy_json, "max_ttl_extensions", name),
            0,
            MAX_EXTENSIONS,
            "max_ttl_extensions",
            name,
        ),
        gitops_reverify=timedelta(
            seconds=_whole(
                _get(policy_json, "gitops_reverify_s", name), 30, 3600, "gitops_reverify_s", name
            )
        ),
        huntable=_huntable(namespaces, "namespaces.json"),
        thresholds=MappingProxyType(_thresholds(thresholds, "thresholds.json")),
        signers=_signers(directory, files[SIGNERS_FILE], roles),
        signers_path=directory / SIGNERS_FILE,
        detectors=detectors,
    )
    if detectors.unnamed_prefixes:
        logger.warning(
            "detectors.json: credential_paths with prefix and no names: %s; with no working folder,"
            " a bare file name of theirs can be not_detected (docs/deployment.md)",
            ", ".join(map(ascii, detectors.unnamed_prefixes)),
        )
    return policy
