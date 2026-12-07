# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The strict ``allowed_signers`` loader: who may sign, in which role.

Every line must be exactly ``<principal> namespaces="bladerunner-approval" <key_type> <key>``.
Anything else (other options, wildcards, other key types, duplicate keys) invalidates the whole
file, because ``ssh-keygen`` would otherwise honour what this loader never looked at.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
from dataclasses import dataclass
from pathlib import Path

# Both are used with ``fullmatch``: ``$`` would also accept a trailing newline.
_LINE = re.compile(
    r'(?P<principal>[a-z0-9._-]+@[a-z]+)[ \t]+namespaces="bladerunner-approval"'
    r"[ \t]+(?P<key_type>[a-z0-9@.-]+)[ \t]+(?P<key>[A-Za-z0-9+/]+={0,2})[ \t]*"
)
_PRINCIPAL = re.compile(r"[a-z0-9._-]+@(operator|security)")
_KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com")
_BOM = b"\xef\xbb\xbf"


class SignersError(ValueError):
    """The allowed signers file is unreadable or not acceptable."""


@dataclass(frozen=True)
class Signer:
    principal: str
    role: str
    key_type: str
    key: str


@dataclass(frozen=True)
class AllowedSigners:
    signers: tuple[Signer, ...]
    text: str

    def principals_for(self, role_set: frozenset[str]) -> tuple[str, ...]:
        return tuple(s.principal for s in self.signers if s.role in role_set)


def _embedded_type(key: str) -> str | None:
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(raw).decode("ascii") != key:
        return None  # non-zero padding bits: another spelling of the same key
    if len(raw) < 4:
        return None
    (size,) = struct.unpack(">I", raw[:4])
    if size == 0 or len(raw) < 4 + size + 4:
        return None
    try:
        return raw[4 : 4 + size].decode("ascii")
    except UnicodeDecodeError:
        return None


def _parse_line(number: int, text: str) -> Signer:
    match = _LINE.fullmatch(text)
    if match is None:
        raise SignersError(f"line {number}: not exactly principal, namespaces option, type, key")
    principal = match["principal"]
    if _PRINCIPAL.fullmatch(principal) is None:
        raise SignersError(f"line {number}: principal is not name@operator or name@security")
    key_type, key = match["key_type"], match["key"]
    if key_type not in _KEY_TYPES:
        raise SignersError(f"line {number}: key type is not allowed")
    if _embedded_type(key) != key_type:
        raise SignersError(f"line {number}: key is not valid base64 of the declared type")
    return Signer(principal, principal.rsplit("@", 1)[1], key_type, key)


def load_allowed_signers(path: Path) -> AllowedSigners:
    try:
        data = path.read_bytes()
    except OSError:
        raise SignersError("cannot read the allowed signers file") from None
    if data.startswith(_BOM):
        raise SignersError("the allowed signers file starts with a BOM")
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise SignersError("the allowed signers file is not valid UTF-8") from None
    if "\r" in text:
        raise SignersError("the allowed signers file has a lone carriage return")
    signers: list[Signer] = []
    seen: set[tuple[str, str]] = set()
    for number, raw in enumerate(text.split("\n"), start=1):
        content = raw.strip(" \t")
        if not content or content.startswith("#"):
            continue
        signer = _parse_line(number, content)
        identity = (signer.key_type, signer.key)
        if identity in seen:
            raise SignersError(f"line {number}: duplicate key")
        seen.add(identity)
        signers.append(signer)
    if not signers:
        raise SignersError("no signers in the allowed signers file")
    return AllowedSigners(tuple(signers), text)
