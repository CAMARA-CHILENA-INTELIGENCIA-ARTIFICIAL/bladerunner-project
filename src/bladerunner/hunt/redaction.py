# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Replaces secrets with fingerprints before evidence is written.

A secret is recognized by its type, by the name it is stored under or by its shape. One that
has none of these, in the middle of free text or after a short option such as ``-p``, is not
detected. In doubt, text is hidden.

The input is hostile: every pattern must run in linear time.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping

from pydantic import SecretBytes, SecretStr

# Limit for one payload, in characters; every value counts as ten more. Nested references to the
# same object can expand a small payload without end.
_MAX_SIZE = 4_000_000

# What to hide under a name. A number under a token name is usually a count.
_NOTHING, _TEXT, _TEXT_AND_NUMBERS = range(3)

_FINGERPRINT = re.compile(r"secret:hmac-sha256:[0-9a-f]{16}")

_NAMES = (
    r"passw|passphrase|pwd|pass(?![a-z])|secret(?!:hmac-sha256:[0-9a-f]{16}\b)|credential|cookie"
    r"|auth(?![a-z])|authorization|(?:api|access|private)[\W_]?key"
)
_SENSITIVE = re.compile(_NAMES, re.IGNORECASE)

# What separates a name from its value in text: `=`, `: `, `" : "`, ` => `.
_IS = r"""[\\"']{0,4}\s*[=:]+>?"""
_COUNT = rf"s{_IS}\s*\d+(?:[\s,;}}\])]|\Z)"
_QUOTED = r"""(?<=")(?:[^"\\]+|\\.)+|(?<=')(?:[^'\\]+|\\.)+"""

# The start of a command-line option with a sensitive name, and what separates it from the next
# argument: ` `, `", "`.
_NEXT = r"""[\\"']{0,4}[\s,\\]+["']?"""
_OPTION = (
    r"(?<![\w-])--?(?=\w)[\w.-]{0,40}?"
    rf"(?:{_NAMES}|token(?!s{_NEXT}\d+(?:[\s,;\"')\]]|\Z)))"
)

# Each pattern has two groups: what is kept and the secret. Private keys go first: they contain
# spaces, so another pattern could hide only their first word.
_PATTERNS = (
    re.compile(
        r"()(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
        r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z))",
        re.DOTALL,
    ),
    # AWS, GitHub and JWT. A JWT only starts after a character that cannot be part of it.
    re.compile(
        r"()((?:AKIA|ASIA)[A-Z0-9]{16}|gh[a-z]_[A-Za-z0-9]{36,}|github_pat_\w{22,}"
        r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){2,})"
    ),
    re.compile(r"(://)([^\s/]+)(?=@)"),
    # These headers can hold several values, so the rest of the line is hidden.
    re.compile(
        rf"""((?:authorization|cookie){_IS}(?!\s*["']?bearer\s)\s*["']?)({_QUOTED}|[^\r\n]+)""",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        rf"((?:{_NAMES}|token(?!{_COUNT}))[\w.-]{{0,40}}{_IS}\s*"
        rf"""(?:(?:bearer|basic)\s+)?\\{{0,4}}["']?)({_QUOTED}|[^\s&;]*[^\s&;"'])""",
        re.IGNORECASE | re.DOTALL,
    ),
    # After the names, or `Bearer token: x` would lose the name and keep the secret.
    re.compile(r"""(bearer[\s:="']+)([^\s"']+)""", re.IGNORECASE),
    # `--password x`. An option followed by another sensitive option has no value of its own.
    re.compile(
        rf"({_OPTION}[\w.-]{{0,40}}(?!{_NEXT}{_OPTION}){_NEXT}(?:(?:bearer|basic)\s+)?)"
        rf"""({_QUOTED}|\S*[^\s"'])""",
        re.IGNORECASE | re.DOTALL,
    ),
)


class Redactor:
    """Fingerprints depend on ``key``: they can only be compared, or guessed, by its holder."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def redact(self, value: object) -> object:
        """Return a copy of ``value``, made only of JSON types, without its secrets.

        Raises TypeError, ValueError or RecursionError, without the content, if ``value`` has
        types that JSON does not, is too large or is nested too deeply.
        """
        return self._redact(value, _NOTHING, [_MAX_SIZE])

    def _redact(self, value: object, hide: int, left: list[int]) -> object:
        left[0] -= 10 + (len(value) if isinstance(value, str) else 0)
        if left[0] < 0:
            raise ValueError("the payload is too large")
        if isinstance(value, SecretStr):
            return self._fingerprint(str(value.get_secret_value()))
        if isinstance(value, SecretBytes):
            return self._fingerprint(value.get_secret_value().decode(errors="surrogateescape"))
        if isinstance(value, str):
            return self._fingerprint(value) if hide else self._redact_text(value)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return self._fingerprint(str(value)) if hide == _TEXT_AND_NUMBERS else value
        if isinstance(value, (list, tuple)):
            return [
                self._redact(item, max(hide, _hidden_after(previous, item)), left)
                for previous, item in zip((None, *value), value)
            ]
        if isinstance(value, Mapping):
            return self._redact_mapping(value, hide, left)
        raise TypeError(f"JSON has no {type(value).__name__}")

    def _redact_mapping(
        self, value: Mapping[object, object], hide: int, left: list[int]
    ) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in value.items():
            # Kubernetes writes an environment variable as {"name": ..., "value": ...}.
            name = value.get("name") if key == "value" else key
            redacted = self._redact(item, max(hide, _hidden_under(name)), left)
            if key is None or isinstance(key, (int, float)):
                key = json.dumps(key)
            new_key = self._redact(key, hide, left)
            if not isinstance(new_key, str):
                raise TypeError(f"a JSON key cannot be a {type(key).__name__}")
            if new_key in result:
                raise ValueError("two keys become the same key")
            result[new_key] = redacted
        return result

    def _redact_text(self, text: str) -> str:
        for pattern in _PATTERNS:
            text = pattern.sub(lambda match: match[1] + self._fingerprint(match[2]), text)
        return text

    def _fingerprint(self, secret: str) -> str:
        if _FINGERPRINT.fullmatch(secret):
            return secret
        digest = hmac.new(self._key, secret.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"


def _hidden_under(name: object) -> int:
    if not isinstance(name, str):
        return _NOTHING
    if _SENSITIVE.search(name):
        return _TEXT_AND_NUMBERS
    return _TEXT if "token" in name.lower() else _NOTHING


def _hidden_after(previous: object, item: object) -> int:
    """What to hide in an argument because the previous one is an option with a sensitive name."""
    if not _is_sensitive_option(previous) or _is_sensitive_option(item):
        return _NOTHING
    hidden = _hidden_under(previous)
    is_count = isinstance(item, str) and item.isdigit() and str(previous).lower().endswith("tokens")
    return _NOTHING if hidden == _TEXT and is_count else hidden


def _is_sensitive_option(value: object) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"--?\w[\w.-]*", value) is not None
        and _hidden_under(value) != _NOTHING
    )
