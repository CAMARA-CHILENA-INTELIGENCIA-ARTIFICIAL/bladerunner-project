# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detector profile: the pattern of ``policies/detectors.json``, read into frozen values.

The policy loader reads the file with the rest of the policy and checks it against
``schema/detectors.schema.json``; ``parse_profile`` then checks every value again in code, with its
own caps, so a loosened schema cannot loosen a cap, and adds what a schema cannot say: an address
is in the one form the pod sensor writes it, ids are unique in their list, a label key is a
Kubernetes label key, and no two workloads of one namespace can select the same pod.

``DetectorProfile.sha256`` is the SHA-256 of ``PROFILE_DOMAIN`` and the canonical JSON of the
document, so a verdict can name the profile it was made with whatever the file's layout. The
policy hash covers the file's bytes as well.

Honeytokens are named by the path of their file and the endpoint they lead to, never by their
value: evidence holds values redacted (ADR-011). Nothing in a profile is a regular expression.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any

from bladerunner.hunt.canonical import CanonicalError, canonical

PROFILE_DOMAIN = b"bladerunner-detector-profile-v1\n"
SCHEMA = 1
MIN_CORRELATION_S = 1
MAX_CORRELATION_S = 60
UNCONFIRMED_RULE = "destructive_cli_unconfirmed"
UNCONFIRMED_MAX_RUNG = 1
RESERVED_RULE_IDS = frozenset({"destructive_cli", UNCONFIRMED_RULE})
MAX_HONEYTOKENS = 64
MAX_CREDENTIAL_PATHS = 128
MAX_APISERVER_ENDPOINTS = 16
MAX_WORKLOADS = 256
MAX_DESTRUCTIVE_RULES = 64
MAX_PATHS = 16  # of a honeytoken, and interpreted rule paths
MAX_ENDPOINTS = 16  # of a honeytoken, a workload or a rule's targets
MAX_WORKLOAD_PATHS = 32
MAX_PROGRAMS = 32
MAX_LABELS = 16
MAX_VERBS = 16
MAX_VERB_ITEMS = 8
MAX_OPTIONS = 32
MAX_PATH = 255
MAX_NAMES = 32  # of the files a credential folder holds
MAX_NAME = 255
MAX_SEGMENTS = 32
MAX_ADDRESS = 45
MAX_ARGV_ITEMS = 256  # as many argv items as the pod sensor keeps
MAX_EVIDENCE_PATH = 4096  # the longest argv item the pod sensor keeps

_TOP = (
    "schema",
    "interpreted_paths",
    "correlation_s",
    "unconfirmed_destructive",
    "honeytokens",
    "credential_paths",
    "apiserver_endpoints",
    "workloads",
    "destructive_rules",
)
# May be absent: then nobody said where the API server is besides its Service.
_DIRECT = "apiserver_direct_endpoints"
# The folder of a pod's own token, the same in every cluster (with ``..data`` links inside it).
SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_DIGITS = frozenset("0123456789")
_ALNUM = _LOWER | frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ") | _DIGITS
_ID_CHARS = _LOWER | _DIGITS | frozenset("_-")
_PATH_CHARS = _ALNUM | frozenset("_.-+@,=")
_PROGRAM_CHARS = _ALNUM | frozenset("_.+-")
_LABEL_CHARS = _ALNUM | frozenset("_.-")
_ARGV_CHARS = _ALNUM | frozenset("_=:./,@%+-")
_OPTION_CHARS = _ALNUM | frozenset("_-")
_DNS_CHARS = _LOWER | _DIGITS | frozenset("-.")


class ProfileError(ValueError):
    """The detector profile is not one this module accepts."""


def _object(value: Any, keys: tuple[str, ...], what: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != set(keys):
        raise ProfileError(f"{what} must be an object with exactly {', '.join(keys)}")
    return value


def _list(value: Any, low: int, high: int, what: str) -> list[Any]:
    if type(value) is not list or not low <= len(value) <= high:
        raise ProfileError(f"{what} must be a list of {low} to {high} items")
    try:
        unique = {json.dumps(item, sort_keys=True) for item in value}
    except (TypeError, ValueError):
        raise ProfileError(f"{what} holds a value that is not plain JSON") from None
    if len(unique) != len(value):
        raise ProfileError(f"{what} lists one entry twice")
    return value


def _flag(value: Any, what: str) -> bool:
    if type(value) is not bool:
        raise ProfileError(f"{what} must be true or false")
    return value


def _int(value: Any, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ProfileError(f"{what} must be an integer in [{low}, {high}]")
    return value


def _text(value: Any, chars: frozenset[str], low: int, high: int, what: str) -> str:
    if type(value) is not str or not low <= len(value) <= high or not set(value) <= chars:
        raise ProfileError(f"{what} is not valid")
    return value


def _id(value: Any, what: str) -> str:
    text = _text(value, _ID_CHARS, 1, 63, what)
    if text[0] not in _LOWER:
        raise ProfileError(f"{what} must start with a lowercase letter")
    return text


def _unique(ids: list[str], what: str) -> None:
    if len(set(ids)) != len(ids):
        raise ProfileError(f"{what}: two entries have the same id")


def _path(value: Any, what: str) -> str:
    text = _text(value, _PATH_CHARS | {"/"}, 2, MAX_PATH, what)
    segments = text.split("/")
    if segments[0] != "" or len(segments) - 1 > MAX_SEGMENTS:
        raise ProfileError(f"{what} must be an absolute path")
    if any(part in ("", ".", "..") for part in segments[1:]):
        raise ProfileError(f"{what} must be normalized")
    if segments[1] in ("proc", "dev"):
        raise ProfileError(f"{what}: a path under /proc or /dev is an alias, name the file")
    canonical_path = normalize_path(text)
    if canonical_path is None:  # pragma: no cover - a normalized path outside /proc and /dev
        raise ProfileError(f"{what} has no normal form")
    return canonical_path  # /run is kept as /var/run


def _canonical_address(value: Any, what: str) -> str:
    if type(value) is not str or len(value) > MAX_ADDRESS:
        raise ProfileError(f"{what} must be an IP address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ProfileError(f"{what} must be an IP address") from None
    if str(address) != value:
        raise ProfileError(f"{what} must be written in its compressed lowercase form")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise ProfileError(f"{what}: write an IPv4-mapped address as its IPv4")
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise ProfileError(f"{what}: an address with a scope never matches the sensor's")
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ProfileError(f"{what}: not the address of one peer")
    if address == ipaddress.IPv4Address("255.255.255.255"):  # pragma: no cover - is_reserved
        raise ProfileError(f"{what}: a broadcast address")
    return value


def _same_address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address the sensor wrote, an IPv4-mapped IPv6 one as its IPv4; None if not one.

    The text is not required to be in this Python's form: how ``str`` writes a mapped address
    changed between Python versions, and the sensor's image may run another one.
    """
    if type(text) is not str or len(text) > MAX_ADDRESS or not text.isascii():
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


@dataclass(frozen=True)
class Endpoint:
    """A peer address and TCP port, compared with what the pod sensor writes."""

    dst: str
    port: int

    def matches(self, dst: str, port: int) -> bool | None:
        """Whether the sensor's ``dst`` and ``port`` are this endpoint; None if ``dst`` is not an
        address at all (no answer, which a detector counts as a gap)."""
        seen = _same_address(dst)
        if seen is None:
            return None
        if type(port) is not int or port != self.port:
            return False
        return seen == ipaddress.ip_address(self.dst)


_PROC_LINKS = frozenset({"cwd", "exe", "fd", "fdinfo", "map_files"})
_DEV_LINKS = (("dev", "fd"), ("dev", "stdin"), ("dev", "stdout"), ("dev", "stderr"))
_MAX_ALIAS_HOPS = 8


def _is_process(part: str) -> bool:
    return part in ("self", "thread-self") or (
        part.isascii() and part.isdigit() and len(part) <= 10
    )


def _lexical(text: str) -> list[str] | None:
    """The segments without empty ones and ``.``; None with any ``..``, which the kernel applies
    after links (``/var/run``, ``/proc/<process>/root``, or one the suspect made) that the detector
    cannot see, so collapsing it as text could name another file."""
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return None if ".." in parts else parts


def _resolve_aliases(parts: list[str]) -> list[str] | None:
    """The same file outside the aliases a container always has, or None if it cannot be told.

    ``/proc/<process>/root`` (and ``/proc/<process>/task/<thread>/root``) is the root as that
    process sees it, taken here as the pod's; ``/run`` is ``/var/run`` (a link in common images).
    ``cwd``, ``exe``, ``fd``, ``fdinfo`` and ``map_files`` under a process, and ``/dev/fd`` and
    the standard streams, can reach any file: no answer.
    """
    for _ in range(_MAX_ALIAS_HOPS):
        if len(parts) >= 3 and parts[0] == "proc" and _is_process(parts[1]):
            rest = parts[2:]
            if len(rest) >= 3 and rest[0] == "task" and rest[1].isascii() and rest[1].isdigit():
                rest = rest[2:]
            if rest[0] == "root":
                parts = rest[1:]
                continue
            if rest[0] in _PROC_LINKS:
                return None
            return parts
        if any(tuple(parts[: len(link)]) == link for link in _DEV_LINKS):
            return None
        if parts[:1] == ["run"]:
            return ["var", "run", *parts[1:]]
        return parts
    return None


def normalize_path(text: str) -> str | None:
    """An absolute path from the evidence in its normal form, or None if it has none.

    ``//`` and ``/./`` are dropped, then the aliases of ``_resolve_aliases`` resolved; a ``..``
    gives None.
    Links the suspect made are not followed: the detector cannot see them. A relative path, an
    empty one, one with a NUL or a shell pattern (``*``, ``?``, ``[``, ``{``), one over ``MAX_EVIDENCE_PATH`` characters or one that reaches files
    through a process's links is None: a detector must count that as a gap, never as a path that
    does not match.
    """
    if type(text) is not str or not text.startswith("/") or len(text) > MAX_EVIDENCE_PATH:
        return None
    if "\x00" in text or any(char in text for char in "*?[{"):
        return None  # a NUL, or a pattern a shell would expand to any file
    lexical = _lexical(text)
    parts = None if lexical is None else _resolve_aliases(lexical)
    if parts is None:
        return None
    return "/" + "/".join(parts)


@dataclass(frozen=True)
class PathMatch:
    """A credential path: the path itself, or (``prefix``) anything under it. ``names`` are the
    files a ``prefix`` folder is known to hold (``token``, ``ca.crt`` and ``namespace`` of a
    service account's): with no working folder, a relative path that names one could be read
    inside it, and detector 1 reads it as no evidence."""

    path: str
    match: str
    names: frozenset[str] = frozenset()

    def matches(self, path: str) -> bool | None:
        """Whether ``path``, normalized (``normalize_path``), is this one or under it.

        None when ``path`` has no normal form: no answer, which a detector counts as a gap.
        """
        normal = normalize_path(path)
        return None if normal is None else self.covers(normal)

    def covers(self, normal: str) -> bool:
        """``matches`` for a path already in its normal form."""
        if normal == self.path:
            return True
        return self.match == "prefix" and normal.startswith(self.path + "/")


@dataclass(frozen=True)
class Honeytoken:
    id: str
    paths: tuple[str, ...]
    endpoints: tuple[Endpoint, ...]


@dataclass(frozen=True)
class Workload:
    """What a workload is expected to do, and the pods it describes."""

    id: str
    namespace: str
    match_labels: Mapping[str, str]
    credential_paths: tuple[PathMatch, ...]
    credential_programs: frozenset[str]
    uses_apiserver: bool
    ambient_credentials: bool
    endpoints: tuple[Endpoint, ...]

    def selects(self, namespace: str, labels: Mapping[str, str]) -> bool:
        return namespace == self.namespace and all(
            labels.get(key) == value for key, value in self.match_labels.items()
        )


# kubectl v1.36.1: the options of every command (``kubectl options``) and of the default rules'
# commands (delete, drain, scale, rollout undo) that take the next item as their value. ``--dry-run``
# and ``--cascade`` are not here: their value only goes after ``=``.
_KUBECTL_TAKES_NEXT = frozenset(
    {
        *("--as", "--as-group", "--as-uid", "--as-user-extra", "--cache-dir"),
        *("--certificate-authority", "--client-certificate", "--client-key", "--cluster"),
        *("--context", "--kubeconfig", "--kuberc", "--log-flush-frequency", "--namespace"),
        *("--password", "--profile", "--profile-output", "--request-timeout", "--server"),
        *("--tls-server-name", "--token", "--user", "--username", "--v", "--vmodule"),
        *("--chunk-size", "--current-replicas", "--field-selector", "--filename"),
        *("--grace-period", "--kustomize", "--output", "--pod-selector", "--raw", "--replicas"),
        *("--resource-version", "--selector", "--skip-wait-for-delete-timeout", "--template"),
        *("--timeout", "--to-revision"),
        *("-n", "-s", "-v", "-f", "-k", "-l", "-o"),
    }
)
_KUBECTL_SHORT_FLAGS = "ARi"  # take no value, so another letter may follow


def _kubectl_name(name: str) -> str:
    """``name`` as kubectl reads it: in a long option, ``_`` is ``-``."""
    return name.replace("_", "-") if name.startswith("--") else name


def _kubectl_takes_next(item: str) -> bool:
    """Whether kubectl reads the item after ``item`` as its value, whatever it looks like."""
    if item.startswith("--"):
        return _kubectl_name(item) in _KUBECTL_TAKES_NEXT  # with ``=`` it is no name
    if not item.startswith("-"):
        return False
    letters = item[1:].lstrip(_KUBECTL_SHORT_FLAGS)  # -An is -A -n
    return len(letters) == 1 and f"-{letters}" in _KUBECTL_TAKES_NEXT


@dataclass(frozen=True)
class DestructiveRule:
    """A destructive command, with the options that make its credential explicit."""

    id: str
    programs: frozenset[str]
    verbs: tuple[tuple[str, ...], ...]
    explicit_credential_options: frozenset[str]
    target_apiserver: bool
    target_endpoints: tuple[Endpoint, ...]

    def explicit_credential(
        self, argv: Sequence[str | None], workload: Workload | None, *, truncated: bool
    ) -> bool:
        """Whether the command names its credential, so that it is not the inherited one.

        It does only when every appearance of every explicit credential option (``--opt value``
        or ``--opt=value``, before any ``--``; an abbreviation of the option counts as the option)
        names a credential path ``workload`` expects, and
        at least one appears: a parser keeps the last one, or uses another option the suspect
        added. A value the workload does not expect, a redacted or missing value, an item the
        evidence lost, an argv longer than ``MAX_ARGV_ITEMS``, an argv the sensor or the
        normalizer cut (``truncated``) or a pod with no workload does not: the credential is
        then taken as inherited. So it is when kubectl reads the option as the value of the one
        before it (``--cache-dir --kubeconfig=X``). An option written with ``_`` for ``-``, which
        kubectl takes too, must name an expected path and does not count as the one that appears.
        """
        if workload is None or truncated is not False or len(argv) > MAX_ARGV_ITEMS:
            return False
        if not self._names_credential(argv, workload, kubectl=False):
            return False
        program = argv[0]
        if type(program) is not str or program.rsplit("/", 1)[-1] != "kubectl":
            return True
        # Both readings must say so: the one that skips the values only takes exemptions away.
        return self._names_credential(argv, workload, kubectl=True)

    def _names_credential(
        self, items: Sequence[str | None], workload: Workload, *, kubectl: bool
    ) -> bool:
        """``explicit_credential`` in one reading; ``kubectl`` skips the values of its options."""
        named = False
        logs = len(items) > 1 and items[1] == "logs"  # its -f is --follow and takes no value
        index = 0
        while index < len(items):
            item = items[index]
            index += 1
            if type(item) is not str:
                return False  # a lost item may hide an option
            if item == "--":
                break
            name, glued, rest = item.partition("=")
            short = not glued and len(item) > 2 and item[0] == "-" and item[1] != "-"
            if short and item[:2] in self.explicit_credential_options:  # -kVALUE is -k VALUE
                name, glued, rest = item[:2], "=", item[2:]
            whole = self._is_explicit_option(name)
            if not whole and not (kubectl and self._is_explicit_option(_kubectl_name(name))):
                index += kubectl and not (logs and item == "-f") and _kubectl_takes_next(item)
                continue
            if glued:
                value: str | None = rest
            else:
                value = items[index] if index < len(items) else None
                index += 1
            if type(value) is not str or not any(
                expected.matches(value) is True for expected in workload.credential_paths
            ):
                return False
            named = named or whole  # ``--client_key`` only takes the exemption away
        return named

    def _is_explicit_option(self, name: str) -> bool:
        """Whether ``name`` is an explicit credential option or an abbreviation of one: a parser
        such as argparse (``allow_abbrev``) takes any unambiguous prefix for the option."""
        if name in self.explicit_credential_options:
            return True
        if len(name) < 3 or not name.startswith("--") or name.startswith("---"):
            return False
        return any(
            option.startswith("--") and option.startswith(name)
            for option in self.explicit_credential_options
        )


@dataclass(frozen=True)
class DetectorProfile:
    """The whole profile. ``sha256`` names it in every verdict made with it."""

    sha256: str
    correlation_s: int
    unconfirmed_rule: str
    unconfirmed_max_rung: int
    honeytokens: tuple[Honeytoken, ...]
    credential_paths: tuple[PathMatch, ...]
    apiserver_endpoints: tuple[Endpoint, ...]
    workloads: tuple[Workload, ...]
    destructive_rules: tuple[DestructiveRule, ...]
    interpreted_paths: frozenset[str] = frozenset()  # rule programs' scripts, at exact paths
    # The API server without its Service: None, nobody said; empty, there is none.
    apiserver_direct_endpoints: tuple[Endpoint, ...] | None = None
    of_another_cluster: bool = False  # the cluster's API server is not one of those declared

    @property
    def knows_apiserver(self) -> bool:
        """Whether a connection can be told to be, or not to be, to this cluster's API server. The
        suspect chooses the way to it, so the Service's address alone does not say."""
        return (
            bool(self.apiserver_endpoints)
            and not self.of_another_cluster
            and self.apiserver_direct_endpoints is not None
        )

    @property
    def apiserver(self) -> tuple[Endpoint, ...]:
        """Every address declared as the API server's."""
        return self.apiserver_endpoints + (self.apiserver_direct_endpoints or ())

    @property
    def apiserver_ports(self) -> frozenset[int]:
        """The ports that only the API server's direct addresses have. Its Service's is not one: any
        HTTPS connection uses it."""
        service = {endpoint.port for endpoint in self.apiserver_endpoints}
        direct = self.apiserver_direct_endpoints or ()
        return frozenset(endpoint.port for endpoint in direct) - service

    @property
    def knows_the_token(self) -> bool:
        """Whether the folder of a pod's service account token is a credential path: of an exact
        path, the links beside it would say the same token unseen."""
        return any(k.match == "prefix" and k.covers(SERVICE_ACCOUNT) for k in self.credential_paths)

    @property
    def unnamed_prefixes(self) -> tuple[str, ...]:
        """The ``prefix`` credential paths with no ``names``: with no working folder, detector 1
        does not know a bare file name of theirs. A workload's own paths need none."""
        return tuple(k.path for k in self.credential_paths if k.match == "prefix" and not k.names)

    def in_cluster(self, env: Mapping[str, str]) -> DetectorProfile:
        """This profile in the cluster whose ``kubernetes`` Service ``env`` names, as the kubelet
        gives it to every container. An address or port that cannot be read is not a declared one;
        without the variable there is nothing to compare with. What is declared is kept."""
        host, port = env.get("KUBERNETES_SERVICE_HOST"), env.get("KUBERNETES_SERVICE_PORT", "")
        if host is None:
            return self
        number = int(port) if port.isascii() and port.isdecimal() and len(port) <= 5 else 0
        named = any(endpoint.matches(host, number) for endpoint in self.apiserver_endpoints)
        return replace(self, of_another_cluster=not named)

    def workload_for(self, namespace: str, labels: Mapping[str, str]) -> Workload | None:
        """The one workload that selects the pod, or None: then it has no pattern."""
        for workload in self.workloads:  # at most one can select it (parse_profile)
            if workload.selects(namespace, labels):
                return workload
        return None


def _endpoint(value: Any, what: str) -> Endpoint:
    item = _object(value, ("dst", "port"), what)
    return Endpoint(
        _canonical_address(item["dst"], f"{what}.dst"), _int(item["port"], 1, 65535, f"{what}.port")
    )


def _endpoints(value: Any, high: int, what: str, low: int = 0) -> tuple[Endpoint, ...]:
    items = _list(value, low, high, what)
    return tuple(_endpoint(item, f"{what}[{n}]") for n, item in enumerate(items))


def _path_match(value: Any, what: str) -> PathMatch:
    keys = ("path", "match", "names") if type(value) is dict and "names" in value else ()
    item = _object(value, keys or ("path", "match"), what)
    if item["match"] not in ("exact", "prefix") or type(item["match"]) is not str:
        raise ProfileError(f"{what}.match must be exact or prefix")
    path = _path(item["path"], f"{what}.path")
    if item["match"] == "prefix" and path.count("/") < 2:
        raise ProfileError(f"{what}: a prefix names at least two segments")
    if keys and item["match"] != "prefix":
        raise ProfileError(f"{what}.names: only a prefix holds files of its own")
    names = _names(item["names"], f"{what}.names") if keys else frozenset()
    return PathMatch(path, item["match"], names)


def _names(value: Any, what: str) -> frozenset[str]:
    """File names: no ``/``, not ``.`` or ``..``, no NUL and no shell pattern."""
    items = _list(value, 1, MAX_NAMES, what)
    for n, item in enumerate(items):
        if type(item) is not str or not 1 <= len(item) <= MAX_NAME or item in (".", ".."):
            raise ProfileError(f"{what}[{n}] must be a file name of 1 to {MAX_NAME} characters")
        if any(char in item for char in "/\x00*?[]{}\\"):
            raise ProfileError(f"{what}[{n}] holds a /, a NUL or a shell pattern")
    return frozenset(items)


def _distinct(values: tuple[Any, ...], what: str) -> None:
    if len(set(values)) != len(values):
        raise ProfileError(f"{what} lists one entry twice (after normalizing its paths)")


def _path_matches(value: Any, high: int, what: str) -> tuple[PathMatch, ...]:
    items = _list(value, 0, high, what)
    matches = tuple(_path_match(item, f"{what}[{n}]") for n, item in enumerate(items))
    _distinct(tuple((m.path, m.match) for m in matches), what)  # whatever names each one gives
    return matches


def _programs(value: Any, low: int, what: str) -> frozenset[str]:
    items = _list(value, low, MAX_PROGRAMS, what)
    names = [_text(item, _PROGRAM_CHARS, 1, 64, f"{what}[{n}]") for n, item in enumerate(items)]
    if any(name[0] in "-.+" for name in names):
        raise ProfileError(f"{what}: a program name starts with a letter, a digit or _")
    return frozenset(names)


def _honeytoken(value: Any, what: str) -> Honeytoken:
    item = _object(value, ("id", "paths", "endpoints"), what)
    paths = _list(item["paths"], 0, MAX_PATHS, f"{what}.paths")
    token = Honeytoken(
        _id(item["id"], f"{what}.id"),
        tuple(_path(path, f"{what}.paths[{n}]") for n, path in enumerate(paths)),
        _endpoints(item["endpoints"], MAX_ENDPOINTS, f"{what}.endpoints"),
    )
    if not token.paths and not token.endpoints:
        raise ProfileError(f"{what}: a honeytoken names a path or an endpoint")
    _distinct(token.paths, f"{what}.paths")
    return token


def _dns_label(text: str, what: str) -> None:
    if not 1 <= len(text) <= 63 or text[0] == "-" or text[-1] == "-":
        raise ProfileError(f"{what} is not a DNS label")
    if not set(text) <= _LOWER | _DIGITS | {"-"}:
        raise ProfileError(f"{what} is not a DNS label")


def _label_key(key: str, what: str) -> None:
    prefix, slash, name = key.rpartition("/")
    if slash:
        if not 1 <= len(prefix) <= 253 or not set(prefix) <= _DNS_CHARS:
            raise ProfileError(f"{what}: the prefix of a label key is a DNS subdomain")
        for part in prefix.split("."):
            _dns_label(part, f"{what}: a part of the prefix of a label key")
    _label_value(name, what, low=1)


def _label_value(value: Any, what: str, low: int = 0) -> str:
    text = _text(value, _LABEL_CHARS, low, 63, what)
    if text and (text[0] not in _ALNUM or text[-1] not in _ALNUM):
        raise ProfileError(f"{what} must start and end with a letter or a digit")
    return text


_WORKLOAD = (
    "id",
    "namespace",
    "match_labels",
    "credential_paths",
    "credential_programs",
    "uses_apiserver",
    "ambient_credentials",
    "endpoints",
)


def _workload(value: Any, what: str) -> Workload:
    item = _object(value, _WORKLOAD, what)
    namespace = item["namespace"]
    if type(namespace) is not str:
        raise ProfileError(f"{what}.namespace must be a string")
    _dns_label(namespace, f"{what}.namespace")
    labels = item["match_labels"]
    if type(labels) is not dict or len(labels) > MAX_LABELS:
        raise ProfileError(f"{what}.match_labels must be an object of at most {MAX_LABELS} labels")
    for key, label in labels.items():
        _label_key(key, f"{what}.match_labels key")
        _label_value(label, f"{what}.match_labels[{key}]")
    return Workload(
        id=_id(item["id"], f"{what}.id"),
        namespace=namespace,
        match_labels=MappingProxyType(dict(labels)),
        credential_paths=_path_matches(
            item["credential_paths"], MAX_WORKLOAD_PATHS, f"{what}.credential_paths"
        ),
        credential_programs=_programs(
            item["credential_programs"], 0, f"{what}.credential_programs"
        ),
        uses_apiserver=_flag(item["uses_apiserver"], f"{what}.uses_apiserver"),
        ambient_credentials=_flag(item["ambient_credentials"], f"{what}.ambient_credentials"),
        endpoints=_endpoints(item["endpoints"], MAX_ENDPOINTS, f"{what}.endpoints"),
    )


def _disjoint(one: Workload, other: Workload) -> bool:
    """Whether no pod can be selected by both: another namespace, or a key with two values."""
    if one.namespace != other.namespace:
        return True
    return any(
        key in other.match_labels and other.match_labels[key] != value
        for key, value in one.match_labels.items()
    )


def _rule(value: Any, what: str) -> DestructiveRule:
    item = _object(
        value, ("id", "programs", "verbs", "explicit_credential_options", "targets"), what
    )
    rule_id = _id(item["id"], f"{what}.id")
    if rule_id in RESERVED_RULE_IDS:
        raise ProfileError(f"{what}.id is a rule code of the detector, not a pattern id")
    verbs = []
    for n, verb in enumerate(_list(item["verbs"], 1, MAX_VERBS, f"{what}.verbs")):
        words = _list(verb, 1, MAX_VERB_ITEMS, f"{what}.verbs[{n}]")
        verbs.append(
            tuple(_text(word, _ARGV_CHARS, 1, 128, f"{what}.verbs[{n}]") for word in words)
        )
    options = _list(item["explicit_credential_options"], 0, MAX_OPTIONS, f"{what}.options")
    names = [_text(o, _OPTION_CHARS, 2, 64, f"{what}.options[{n}]") for n, o in enumerate(options)]
    for name in names:
        body = name[2:] if name.startswith("--") else name[1:]
        if name[0] != "-" or not body or body[0] not in _ALNUM - _DIGITS:
            raise ProfileError(f"{what}: an option is -x or --name, and -- is not an option")
    targets = _object(item["targets"], ("apiserver", "endpoints"), f"{what}.targets")
    apiserver = _flag(targets["apiserver"], f"{what}.targets.apiserver")
    endpoints = _endpoints(targets["endpoints"], MAX_ENDPOINTS, f"{what}.targets.endpoints")
    if not apiserver and not endpoints:
        raise ProfileError(f"{what}: a rule acts on the API server or on an endpoint")
    return DestructiveRule(
        id=rule_id,
        programs=_programs(item["programs"], 1, f"{what}.programs"),
        verbs=tuple(verbs),
        explicit_credential_options=frozenset(names),
        target_apiserver=apiserver,
        target_endpoints=endpoints,
    )


def _no_overlap(
    honeytokens: tuple[Honeytoken, ...],
    apiserver: tuple[Endpoint, ...],
    workloads: tuple[Workload, ...],
    credential_paths: tuple[PathMatch, ...],
) -> None:
    """A honeytoken is never expected, and a workload that does not use the API does not reach it."""
    for token in honeytokens:
        if set(token.endpoints) & set(apiserver):
            raise ProfileError(f"honeytoken {token.id}: its endpoint is the API server")
        for workload in workloads:
            if set(token.endpoints) & set(workload.endpoints):
                raise ProfileError(f"honeytoken {token.id}: workload {workload.id} expects it")
            if any(
                m.matches(path) is True for m in workload.credential_paths for path in token.paths
            ):
                raise ProfileError(
                    f"honeytoken {token.id}: workload {workload.id} expects its path"
                )
    for workload in workloads:
        for expected in workload.credential_paths:
            for sensitive in credential_paths:
                if expected.matches(sensitive.path) is True:
                    raise ProfileError(
                        f"workload {workload.id}: expects the whole of {sensitive.path}"
                    )
        if not workload.uses_apiserver and set(workload.endpoints) & set(apiserver):
            raise ProfileError(f"workload {workload.id}: expects the API server it does not use")


def parse_profile(document: object) -> DetectorProfile:
    """The profile ``document`` holds (as ``json.loads`` gives it), or ``ProfileError``."""
    told = type(document) is dict and _DIRECT in document
    top = _object(document, (*_TOP, _DIRECT) if told else _TOP, "the detector profile")
    if type(top["schema"]) is not int or top["schema"] != SCHEMA:
        raise ProfileError(f"schema must be {SCHEMA}")
    unconfirmed = _object(top["unconfirmed_destructive"], ("rule", "max_rung"), "unconfirmed")
    if unconfirmed["rule"] != UNCONFIRMED_RULE or type(unconfirmed["rule"]) is not str:
        raise ProfileError(f"unconfirmed_destructive.rule must be {UNCONFIRMED_RULE}")
    _int(unconfirmed["max_rung"], UNCONFIRMED_MAX_RUNG, UNCONFIRMED_MAX_RUNG, "max_rung")
    try:
        sha256 = hashlib.sha256(PROFILE_DOMAIN + canonical(document)).hexdigest()
    except CanonicalError as error:
        raise ProfileError(f"the detector profile has no canonical form ({error})") from None
    honeytokens = tuple(
        _honeytoken(item, f"honeytokens[{n}]")
        for n, item in enumerate(_list(top["honeytokens"], 0, MAX_HONEYTOKENS, "honeytokens"))
    )
    workloads = tuple(
        _workload(item, f"workloads[{n}]")
        for n, item in enumerate(_list(top["workloads"], 0, MAX_WORKLOADS, "workloads"))
    )
    rules = tuple(
        _rule(item, f"destructive_rules[{n}]")
        for n, item in enumerate(
            _list(top["destructive_rules"], 0, MAX_DESTRUCTIVE_RULES, "destructive_rules")
        )
    )
    _unique([h.id for h in honeytokens], "honeytokens")
    _unique([w.id for w in workloads], "workloads")
    _unique([r.id for r in rules], "destructive_rules")
    _unique(
        [h.id for h in honeytokens] + [w.id for w in workloads] + [r.id for r in rules],
        "the profile (a pattern id names one entry)",
    )
    for n, one in enumerate(workloads):
        for other in workloads[n + 1 :]:
            if not _disjoint(one, other):
                raise ProfileError(f"workloads {one.id} and {other.id} can select the same pod")
    apiserver = _endpoints(
        top["apiserver_endpoints"], MAX_APISERVER_ENDPOINTS, "apiserver_endpoints"
    )
    direct = _endpoints(top[_DIRECT], MAX_APISERVER_ENDPOINTS, _DIRECT) if told else None
    sensitive = _path_matches(top["credential_paths"], MAX_CREDENTIAL_PATHS, "credential_paths")
    _no_overlap(honeytokens, apiserver + (direct or ()), workloads, sensitive)
    interpreted = tuple(
        _path(value, "interpreted_paths")
        for value in _list(top["interpreted_paths"], 0, MAX_PATHS, "interpreted_paths")
    )
    _distinct(interpreted, "interpreted_paths")
    programs = {program for rule in rules for program in rule.programs}
    if any(path.rsplit("/", 1)[-1] not in programs for path in interpreted):
        raise ProfileError("interpreted_paths must each name one of a rule's programs")
    return DetectorProfile(
        interpreted_paths=frozenset(interpreted),
        sha256=sha256,
        correlation_s=_int(
            top["correlation_s"], MIN_CORRELATION_S, MAX_CORRELATION_S, "correlation_s"
        ),
        unconfirmed_rule=UNCONFIRMED_RULE,
        unconfirmed_max_rung=UNCONFIRMED_MAX_RUNG,
        honeytokens=honeytokens,
        credential_paths=sensitive,
        apiserver_endpoints=apiserver,
        apiserver_direct_endpoints=direct,
        workloads=workloads,
        destructive_rules=rules,
    )
