# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Replaces secrets with fingerprints before evidence is written.

A secret is recognized by its type, by its shape or by the name before it. In text, these are
not detected, among others:

- a secret with no name and no known shape;
- a name in the middle of a line with only a space before its value, as in ``the password x``;
- the value of a short option such as ``-p``, except the ``user:password`` of ``-u``, and that one
  too if it is written together, as in ``-ubob:x``;
- Kubernetes ``name``/``value`` pairs;
- XML whose name is in an attribute or is escaped, nested in a tag of the same name, or cut;
- a private key given as a list of lines;
- a secret written with other Unicode characters, or after a no-break space;
- the ``account`` line of ``.netrc``, the items of a list such as ``- password x``, ``sshpass -p``,
  and a token split between the items of a list.

In doubt, text is hidden, and a text that is too long becomes a note with its fingerprint.
A hostile agent can use this to hide its own text, so detectors must read events before redaction.

The input is hostile: reading it must take linear time. While a pattern runs, no other thread does,
so a slow one would also stop whoever wants to abort the session.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from bisect import bisect_left
from collections.abc import Callable, Mapping

from pydantic import SecretBytes, SecretStr

# Limit for one payload, in characters; every value counts as ten more, and an integer as its
# digits. Nested references to the same object can expand a small payload without end.
_MAX_SIZE = 2_000_000

# Longest text that is searched for secrets, in characters. Provisional: TASK-023 will adjust it.
_MAX_TEXT = 256 * 1024

# What to hide under a name. A number under a token name is usually a count.
_NOTHING, _TEXT, _TEXT_AND_NUMBERS = range(3)

_FINGERPRINT = re.compile(r"secret:hmac-sha256:[0-9a-f]{16}")

_KEY_KINDS = "api|access|private|signing|encryption|account"

_SENSITIVE = re.compile(
    rf"passw|passphrase|pwd|pass(?![a-z])|(?!{_FINGERPRINT.pattern}\b)secret|credential|cookie"
    rf"|auth(?![a-z])|authorization|bearer|(?:{_KEY_KINDS})[\W_]?key",
    re.IGNORECASE,
)

_LOGIN_OPTION = r"(?:-[A-Za-z]{0,8}[uU]|--(?:proxy-)?user)"
# Secrets with a known shape. Each pattern has two groups: what is kept and the secret.
_SHAPES = (
    # Private keys go first: another pattern could hide only a part of them.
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
)

# A word whose value is the next word: `--password x`, `Bearer x`.
_OPTION = re.compile(r"--?\w[\w.-]*|bearer", re.IGNORECASE)

# A name and what separates it from its value: `=`, `: `, `" : "`, ` => `, or a space or `", "`
# after an option.
_NAMED = re.compile(
    rf"(?<![\w.-])(?!{_FINGERPRINT.pattern}\b)(?:"
    rf"(?P<name>(?:(?:{_KEY_KINDS})\s)?[\w.-]+)"
    r"(?P<closed>[]\[\\\"']{0,4})\s*(?P<is>[=:]+>?)"
    rf"|(?P<option>{_OPTION.pattern})(?P<option_closed>[\\\"']{{0,4}})[\s,\\]+)",
    re.IGNORECASE,
)
# The patterns from here to the closing tag run after the others, so they can only hide more.
# Tokens with a prefix. `sk-` also ends words such as `task-`.
_TOKEN = re.compile(
    r"(?:sk-(?:ant|proj|svcacct|admin|None)-|gl(?:pat|dt|rt)-|glsa_|xox[a-z]-|xapp-|AIza|pypi-AgE"
    r"|PMAK-|hvs\.|SG\.|ya29\.)[\w.-]{10,}|(?<!\w)1//0[\w-]{20,}"
    r"|(?:(?<![A-Za-z]{2})sk-|[rs]k_(?:live|test|prod)_|hf_|HF_|npm_|dop_v1_|shpat_|dapi|lin_api_"
    r"|pul-|rubygems_|sntryu_|dp\.pt\.)[A-Za-z0-9]{16,}"
)
# What else `-u` can be followed by: the numbers of a user and its group, or a URL. With `-U`, pip
# also takes `git+https://...` and `name @ https://...`.
_NOT_A_LOGIN = rf"(?!\d+:\d+(?![^\s\"'])|(?:[\w.-]+ @ )?\w+(?:\+\w+)?://|{_FINGERPRINT.pattern})"
_LOGIN = re.compile(rf"{_NOT_A_LOGIN}[^:]*:")
# `curl -u user:password`, as a command or as a list written in text. The colon is searched for in
# 257 characters only, or each option would read the rest of the line. A longer user is hidden.
_LOGIN_IN_TEXT = re.compile(
    rf"(?<![\w-]){_LOGIN_OPTION}"
    r"(?:[\\\"']*[ \t]*,\s*|(?:[ \t=]|\\\r?\n)+|[\"']?\r?\n[ \t]*-[ \t]+)"
    rf"(?P<quote>[\\\"']{{1,3}})?"
    rf"(?={_NOT_A_LOGIN}(?(quote)(?:[^\n:\"']{{257}}|[^\n:\"']{{0,256}}[\"']?:)"
    r"|(?:[^\s:=\"']{257}|[^\s:=\"']{0,256}[\"']?:)))"
)
_UNQUOTED = re.compile(r"[^\s:]*:?(?:\"[^\"\n]*\"|'[^'\n]*')?(?:\\.|[^\s\\])*")
_NETRC = re.compile(r"((?:machine|login)\s+\S+\s+password\s+)(\"[^\"]*\"|'[^']*'|\S+)")
# A name at the start of a line, with only a space before its value.
_FIRST_WORD = re.compile(
    r"^([ \t]*([\w.-]+)[ \t]+)(?![=:])(\"[^\"\n]*\"|'[^'\n]*'|\S+)", re.MULTILINE
)
_OPENING_TAG = re.compile(r"<([\w.:-]+)(?:\s[^<>]*)?(?<!/)>")
_CLOSING_TAG = re.compile(r"</([\w.:-]+)\s*>")
_BEFORE_VALUE = re.compile(r"\s*(?:(?:bearer|basic)\s+)?", re.IGNORECASE)
_WORD = re.compile(r"(?:\S*[^\s\"'])?")
# A quote can be tripled or, inside other quotes, doubled. An empty value also has two quotes.
_QUOTE = re.compile(r"""(["'])(?:\1\1|\1(?=[^\s"',;}\])]))?""")
_UNTIL_QUOTE = {
    '"': re.compile(r'(?:[^"\\]+|\\.)*', re.DOTALL),
    "'": re.compile(r"(?:[^'\\]+|\\.)*", re.DOTALL),
}
# JSON values that are not secrets.
_LITERAL = re.compile(r"(?:null|true|false)(?=\s*[,}\]])")
_OPENING = "{[(\\"
_LINE = re.compile(r"[^\n]*")
_INDENTATION = re.compile(r"[ \t-]*")
_NUMBER = re.compile(r"\d+\.?(?=[\s,;&\"')}\]]|\Z)")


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

    def _redact(
        self, value: object, hide: int, left: list[int], is_argument: bool = False
    ) -> object:
        left[0] -= 10 + _length(value)
        if left[0] < 0:
            raise ValueError("the payload is too large")
        if isinstance(value, SecretStr):
            return self._fingerprint(str(value.get_secret_value()))
        if isinstance(value, SecretBytes):
            return self._fingerprint(value.get_secret_value().decode(errors="surrogateescape"))
        if isinstance(value, str):
            return self._fingerprint(value) if hide else self._redact_text(value, is_argument)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return self._fingerprint(str(value)) if hide == _TEXT_AND_NUMBERS else value
        if isinstance(value, (list, tuple)):
            return [
                self._redact(item, max(hide, _hidden_after(previous, item)), left, True)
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
            # Kubernetes writes an environment variable as {"name": ..., "value": ...}, and
            # others use "key".
            names = (value.get("name"), value.get("key")) if key == "value" else (key,)
            redacted = self._redact(item, max(hide, *map(_hidden_under, names)), left)
            if key is None or isinstance(key, (int, float)):
                # Check the size of an integer key before it becomes text.
                if left[0] < _length(key):
                    raise ValueError("the payload is too large")
                key = json.dumps(key)
            new_key = self._redact(key, hide, left)
            if not isinstance(new_key, str):
                raise TypeError(f"a JSON key cannot be a {type(key).__name__}")
            if new_key in result:
                raise ValueError("two keys become the same key")
            result[new_key] = redacted
        return result

    def _redact_text(self, text: str, is_argument: bool) -> str:
        if len(text) > _MAX_TEXT:
            return f"[too long: {len(text)} characters, {self._fingerprint(text)}]"
        for pattern in _SHAPES:
            text = pattern.sub(lambda match: match[1] + self._fingerprint(match[2]), text)
        if "\0" not in text:
            return self._redact_named(text, is_argument)
        # Linux separates the arguments and the environment of a process with NUL.
        arguments = text.split("\0")
        return "\0".join(
            self._fingerprint(item)
            if _hidden_after(previous, item)
            else self._redact_named(item, True)
            for previous, item in zip((None, *arguments), arguments)
        )

    def _redact_first_word(self, match: re.Match[str]) -> str:
        name, value = match[2], match[3]
        if not _hidden_under(name) or _is_count(name, match.string, match.start(3)):
            return match[0]
        return match[1] + self._fingerprint(value)

    def _redact_named(self, text: str, is_argument: bool) -> str:
        result = []
        done = 0
        while match := _NAMED.search(text, done):
            start = end = match.end()
            if _hidden_under(match["name"] or match["option"]):
                start, end = _find_value(text, match, is_argument)
            result.append(text[done:start])
            if end > start:
                result.append(self._fingerprint(text[start:end]))
            done = end
        text = "".join(result) + text[done:]
        text = _TOKEN.sub(lambda match: self._fingerprint(match[0]), text)
        text = self._hide(text, _LOGIN_IN_TEXT, lambda match: _end_of_login(match, is_argument))
        text = _NETRC.sub(lambda match: match[1] + self._fingerprint(match[2]), text)
        closings: dict[str, list[int]] = {}
        for closing in _CLOSING_TAG.finditer(text):
            closings.setdefault(closing[1], []).append(closing.start())
        text = self._hide(text, _OPENING_TAG, lambda match: _end_of_tag(match, closings))
        return _FIRST_WORD.sub(self._redact_first_word, text)

    def _hide(
        self, text: str, pattern: re.Pattern[str], find_end: Callable[[re.Match[str]], int]
    ) -> str:
        """Hide what follows each match, up to where ``find_end`` says."""
        result = []
        done = 0
        while match := pattern.search(text, done):
            result.append(text[done : match.end()])
            done = find_end(match)
            if done > match.end():
                result.append(self._fingerprint(text[match.end() : done]))
        return "".join(result) + text[done:]

    def _fingerprint(self, secret: str) -> str:
        if _FINGERPRINT.fullmatch(secret):
            return secret
        digest = hmac.new(self._key, secret.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"


def _length(value: object) -> int:
    """The characters of a string, or the digits of an integer, counted without writing them."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, int):
        return value.bit_length() * 30103 // 100000 + 1  # log10(2), rounded up
    return 0


def _hidden_under(name: object) -> int:
    if not isinstance(name, str):
        return _NOTHING
    if _SENSITIVE.search(name):
        return _TEXT_AND_NUMBERS
    return _TEXT if "token" in name.lower() else _NOTHING


def _hidden_after(previous: object, item: object) -> int:
    """What to hide in an argument because of the previous one."""
    if not isinstance(previous, str) or not _OPTION.fullmatch(previous):
        return _NOTHING
    if isinstance(item, str) and re.fullmatch(_LOGIN_OPTION, previous) and _LOGIN.match(item):
        return _TEXT
    if isinstance(item, str) and item.isdigit() and _is_count(previous, item, 0):
        return _NOTHING
    return _hidden_under(previous)


def _is_count(name: str, text: str, start: int) -> bool:
    """Whether the value of ``name``, at ``start``, is a count, as in `max_tokens: 5000`."""
    return (
        name.lower().endswith("tokens")
        and _hidden_under(name) == _TEXT
        and _NUMBER.match(text, start) is not None
    )


def _find_value(text: str, match: re.Match[str], is_argument: bool) -> tuple[int, int]:
    """Where the value of a sensitive name starts and ends. Empty if there is nothing to hide."""
    name = match["name"] or match["option"]
    start = _skip(_BEFORE_VALUE, text, match.end())
    is_word = match["option"] is not None or (match["is"] == "=" and start == match.end())
    if match["closed"] and match["is"] == ":" and _LITERAL.match(text, start):
        return start, start
    quote = text[start : start + 1]
    if quote in _UNTIL_QUOTE:
        start = _skip(_QUOTE, text, start)
    elif not (match["closed"] or match["option_closed"]):
        # In `'password=x y'` the quote opens before the name.
        quote = text[max(match.start() - 1, 0) : match.start()]
    if _is_count(name, text, start):
        return start, start
    if is_argument and match.start() == 0 and match["is"] == "=":
        return start, len(text)
    if quote in _UNTIL_QUOTE:
        return start, _skip(_UNTIL_QUOTE[quote], text, start)
    end = _skip(_WORD, text, start)
    # A bracket, or another sensitive name, means that the value goes on after the word.
    if is_word and text[start : start + 1] not in _OPENING and not _hidden_under(text[start:end]):
        return start, end
    return start, _end_of_block(text, match.start(), start)


def _end_of_login(match: re.Match[str], is_argument: bool) -> int:
    text, start = match.string, match.end()
    if is_argument and match.start() == 0:
        return len(text)
    # In `'--user=bob:x y'` the quote opens before the option.
    quote = match["quote"] or text[max(match.start() - 1, 0) : match.start()]
    if quote and not quote.strip("\\\"'"):
        end = text.find(quote, start)
        if end < 0:
            return _skip(_LINE, text, start)
        return _skip(_UNQUOTED, text, end) if text.startswith(f"{quote}:", end) else end
    return _skip(_UNQUOTED, text, start)


def _end_of_tag(match: re.Match[str], closings: Mapping[str, list[int]]) -> int:
    text, start, name = match.string, match.end(), match[1]
    if not _hidden_under(name):
        return start
    positions = closings.get(name, [])
    if (first := bisect_left(positions, start)) < len(positions):
        return positions[first]
    # It was cut, or it is not XML.
    end = _end_of_block(text, match.start(), start)
    return end if text[start:end].strip() else _skip(_LINE, text, min(end + 1, len(text)))


def _end_of_block(text: str, name: int, start: int) -> int:
    """The end of the line, and of the lines below that are more indented than the name.

    A line that ends in a colon continues in the next one.
    """
    line = text.rfind("\n", 0, name) + 1
    indentation = _skip(_INDENTATION, text, line) - line
    end = _skip(_LINE, text, start)
    while end < len(text):
        line = end + 1
        next_end = _skip(_LINE, text, line)
        is_inside = _skip(_INDENTATION, text, line) - line > indentation or text[end - 1] == ":"
        if not is_inside and text[line:next_end].strip():
            break
        end = next_end
    return end


def _skip(pattern: re.Pattern[str], text: str, start: int) -> int:
    match = pattern.match(text, start)
    return match.end() if match else start
