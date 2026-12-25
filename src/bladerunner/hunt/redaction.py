# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Replaces secrets with fingerprints before evidence is written.

A secret is recognized by its type, by its shape or by the name before it. In text, these are
not detected, among others:

- a secret with no name and no known shape;
- a name in the middle of a line with only a space before its value, as in ``the password x``;
- in text, the value of a short option such as ``-p``, except the ``user:password`` of ``-u``, and
  that one too if it is written together, as in ``-ubob:x``, or if the user has more than 256
  characters. In a list, which is read as the arguments of the commands in it (also after a
  wrapper, as in ``sudo curl``), the ``-p`` of ``mysql`` and of ``docker login`` is also hidden,
  and so is, with ``curl``, the ``user:password`` of ``-u`` of any length, also written together;
  text never knows its command, so ``mysql -px``, ``docker login -p x``, ``-ubob:x`` and that long
  user stay as they are in text;
- ``-U``, ``--proxy-user`` and ``-u`` after other short options, as in ``-su``, except with
  ``curl``: as an item of a list before the option, or anywhere before the option in a text;
- Kubernetes ``name``/``value`` pairs (in a table they are read, in any case);
- a name of two words that is not at the start of a line or item, as in ``the api key x``;
- a name that is sensitive only in its middle, if it has more than 512 characters;
- XML whose name is in an attribute or is escaped, nested in a tag of the same name, or cut, and a
  tag right after a letter, a digit or ``_`` with no closing tag after it, as in ``List<Token> t;``;
- a private key given as a list of lines, unless the list starts with its first line (the
  normalizer joins those);
- a secret written with other Unicode characters, or after a no-break space;
- a ``.netrc`` value with no other pair of ``.netrc`` next to it, ``sshpass -p``, ``redis-cli -a``
  and ``aws configure set`` in text (in a list, read as a command's arguments, they are hidden), and
  a token split between the items of a list.

In doubt, text is hidden. A hostile agent can use this to hide its own text, so detectors must read
events before redaction.

The redactor reads data that the normalizer (``events.normalizer``) already bounded: plain JSON of
the exact types (a ``dict`` with ``str`` keys, ``list``, ``str``, an ``int`` of at most 64 bits, a
finite ``float``, ``bool`` and ``None``), at most ``_MAX_DEPTH`` levels deep and at most the size of
a normalized event as compact JSON with ASCII escapes. Anything else is refused
(``Redacted.refused``), never cut: what to keep of a larger input is the normalizer's decision, and
it notes it. A text is searched whole, so a private key is always looked for in all of it.

A valid normalized event stays valid: an untrusted-text record whose redacted text outgrows the
text limit is cut after redaction, keeping its start, marked ``truncated`` and noted
(``text_truncated: redaction``), a note of ``limits_hit`` that outgrows
its own limit keeps its kind and a fingerprint, of two keys that JSON writes alike only the first
is kept (``key_collision: fields``), and an event that still does not validate is refused. Any
other payload with such keys is refused: no key is ever renamed.

What the normalizer cut is hidden where a secret can have been split: the word at the end of a
text it cut (``truncated``), or from the opening of a quoted value the cut left open, and in a
note, every key it changed (``~`` and its mark) and the key that the length of the path cut.

The input is hostile: reading it must take linear time. While a pattern runs, no other thread does,
so a slow one would also delay whoever wants to abort the session.
"""

from __future__ import annotations

import hashlib
import heapq
import hmac
import json
import math
import re
import secrets
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from bladerunner.hunt.events.normalizer import Limits
from bladerunner.hunt.events.schema import validate_event

# What the normalizer gives at most: an event, and a text in it.
_LIMITS = Limits()
_MAX_SIZE = _LIMITS.event
_MAX_TEXT = _LIMITS.text
_MAX_NOTE = 256  # of a note in ``limits_hit``, as event.v1 has it

# The levels of containers that a payload can have. A normalized event has fewer.
_MAX_DEPTH = 32
_MAX_BITS = 64

# In a longer name, only this much of its start and of its end is read.
_MAX_NAME = 256

# How far the user of ``-u`` is looked for.
_MAX_LOGIN = 8 * 1024

# No pattern finds a secret in less.
_SHORTEST = len("pwd=x")

# What to hide under a name. A number under a token name is usually a count.
_NOTHING, _TEXT, _TEXT_AND_NUMBERS = range(3)

_FINGERPRINT = re.compile(r"secret:hmac-sha256:[0-9a-f]{16}")
_PRINT_PREFIX = "secret:hmac-sha256:"
_PRINT_LENGTH = len(_PRINT_PREFIX) + 16

_KEY_KINDS = "api|access|private|signing|encryption|account"

_SENSITIVE = re.compile(
    rf"passw|passphrase|pwd|pass(?![a-z])|(?!{_FINGERPRINT.pattern}\b)secret|credential|cookie"
    rf"|auth(?![a-z])|authorization|bearer|(?:{_KEY_KINDS})[\W_]?key",
    re.IGNORECASE,
)

# The option before a `user:password`. With curl, also `-U`, `--proxy-user` and `-u` after other short
# options; `rsync -au host:/path`, `wget -U agent` and `pip install -U pkg` are not logins.
_LOGIN_OPTION = re.compile(r"-u|--user")
_CURL_LOGIN_OPTION = re.compile(r"-[A-Za-z]{0,8}[uU]|--(?:proxy-)?user")
_CURL = re.compile(r"(?<![\w-])curl(?![\w-])", re.IGNORECASE)
# A private key, up to its end or to the end of the text. It is looked for before anything else, in
# the whole text: another pattern could hide only a part of it, and a part only a part of it.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)
# Secrets with a known shape. Each pattern has two groups: what is kept and the secret.
_SHAPES = (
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
# `-ubob:x`: with curl, a login written together with its option, as `-pX` is with mysql.
_ATTACHED_LOGIN = re.compile(rf"(-[A-Za-z]{{0,8}}[uU]){_NOT_A_LOGIN}[^:]*:")
# `curl -u user:password`, as a command or as a list written in text. The user has a maximum length:
# without it, each option would read the rest of the line.
_LOGIN_IN_TEXT = re.compile(
    rf"(?<![\w-])(?P<option>{_CURL_LOGIN_OPTION.pattern})"
    r"(?:[\\\"']*[ \t]*,\s*|(?:[ \t=]|\\\r?\n)+|[\"']?\r?\n[ \t]*-[ \t]+)"
    rf"(?P<quote>[\\\"']{{1,3}})?"
    rf"(?={_NOT_A_LOGIN}(?(quote)[^\n:\"']{{0,256}}|[^\s:=\"']{{0,256}})[\"']?:)"
)
_UNQUOTED = re.compile(r"[^\s:]*:(?:\"[^\"\n]*\"|'[^'\n]*')?(?:\\.|[^\s\\])*")
# A pair of .netrc: a word and its value.
_NETRC = re.compile(r"(?<!\S)(machine|login|account|passwd|password)\s+(\"[^\"]*\"|'[^']*'|\S+)")
_NETRC_SECRETS = frozenset({"account", "passwd", "password"})
# A name at the start of a line, or of an item of a list, with only a space before its value. The
# name can be two words, as in `api key x`.
_FIRST_WORD = re.compile(
    rf"^([ \t]*(?:-[ \t]+)?((?:(?i:{_KEY_KINDS})[ \t]+)?[\w.-]+)[ \t]+)(?![=:])"
    r"(\"[^\"\n]*\"|'[^'\n]*'|\S+)",
    re.MULTILINE,
)
# A tag, whose attributes can quote `<` and `>`; and, as another pattern, one whose attributes hold
# neither, for a quote that is not closed. What either finds is hidden.
_OPENING_TAG = re.compile(r"<([\w.:-]+)(?:\s(?:[^<>\"']|\"[^\"]*\"|'[^']*')*)?(?<!/)>")
_LOOSE_TAG = re.compile(r"<([\w.:-]+)(?:\s[^<>]*)?(?<!/)>")
_WORD_CHARACTER = re.compile(r"\w")
_CLOSING_TAG = re.compile(r"</([\w.:-]+)\s*>")
_BEFORE_VALUE = re.compile(r"\s*(?:(?:bearer|basic)\s+)?", re.IGNORECASE)
_WORD = re.compile(r"(?:\S*[^\s\"'])?")
# A quote can be tripled or, inside other quotes, doubled. An empty value also has two quotes.
_QUOTE = re.compile(r"""(["'])(?:\1\1|\1(?=[^\s"',;}\])]))?""")
# A quoted value ends at the first quote of its kind followed by the end, a space or one of
# ``,;}])&|<>``; inside double quotes a backslash escapes the next character. A first quote of
# its kind glued to more text, or, inside single quotes, after an odd run of backslashes, runs the
# value to the end, which hides every reading. The pod sensor reads quotes the same way, and the
# cut rule too, except that there only ``,;}])`` may follow a closing quote.
_UNTIL_QUOTE = {
    '"': re.compile(r'(?:[^"\\]+|\\.?)*(?:(?="(?:[\s,;}\])&|<>]|\Z))|.*)', re.DOTALL),
    "'": re.compile(r"(?:[^'\\]+|\\\\|\\(?!'))*(?:(?='(?:[\s,;}\])&|<>]|\Z))|.*)", re.DOTALL),
}
# JSON values that are not secrets.
_LITERAL = re.compile(r"(?:null|true|false)(?=\s*[,}\]])")
_OPENING = "{[(\\"
_LINE = re.compile(r"[^\n]*")
_INDENTATION = re.compile(r"[ \t-]*")
_NUMBER = re.compile(r"\d+\.?(?=[\s,;&\"')}\]]|\Z)")


@dataclass(frozen=True)
class Redacted:
    """A payload without its secrets, or nothing if redaction refused it."""

    content: object
    refused: bool = False


_REFUSED = Redacted(None, refused=True)

# Two keys of a table that JSON writes alike: only the first one is kept.
_KEY_COLLISION = "key_collision: fields"
# A text that fingerprints made longer than a text can be, cut after redaction.
_REDACTION_CUT = "text_truncated: redaction"


class Redactor:
    """Fingerprints depend on ``key``: they can only be compared, or guessed, by its holder."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def redact(self, payload: object, *, max_size: int = _MAX_SIZE) -> Redacted:
        """A copy of ``payload`` without its secrets, or a refusal. Never raises for the data.

        ``payload`` must be what the normalizer gives (see the module); anything else is refused,
        and so is a valid normalized event that cannot stay valid: a source that looks like a
        secret, as its fingerprint is longer than the 32 characters of a source (a type has room for
        it). It must not change while it is redacted, the session redacts its own copy; if it does,
        it is refused. ``max_size`` is of its JSON, without spaces: an event's, unless the caller
        redacts something else (CCHIA's files).
        """
        if not _is_plain(payload, max_size):
            return _REFUSED
        is_event = type(payload) is dict and "fields" in payload and not validate_event(payload)
        added: list[str] = []  # notes of what redaction itself did
        try:
            content = self._redact(payload, _NOTHING, added)
        except RuntimeError:  # a table changed while it was read
            return _REFUSED
        if is_event:
            content = self._fit_notes(payload, content, added)  # type: ignore[arg-type]
            if validate_event(content):
                return _REFUSED
        elif _KEY_COLLISION in added:
            return _REFUSED
        return Redacted(content)

    def _redact(
        self, value: object, hide: int, added: list[str], is_argument: bool = False
    ) -> object:
        quoted = _quoted(value)
        if quoted is not value:
            # A record of the normalizer: its text is read as it would be without it, as an argument
            # if it is one. Its keyed fingerprint stays, as the schema has it.
            record: dict[str, object] = value  # type: ignore[assignment]
            text: str = quoted  # type: ignore[assignment]
            if hide:
                # Hidden: neither its text nor its length is kept. ``truncated`` still says
                # whether the normalizer cut it.
                hidden = self._fingerprint(text)
                return {**record, "quoted": hidden, "length": len(hidden)}
            if record["truncated"] is True:
                # The normalizer cut it: the word at the cut can be part of a secret that no
                # pattern sees whole, so it is hidden.
                start = _start_of_cut(text)
                redacted = self._redact_text(text[:start], is_argument)
                if start < len(text):
                    redacted += self._fingerprint(text[start:])
            else:
                redacted = self._redact_text(text, is_argument)
            if len(redacted) <= _MAX_TEXT:
                return {**record, "quoted": redacted}
            # Fingerprints made it longer than a text can be: it is cut after redaction, so no
            # secret is lost in the cut, and never in the middle of a fingerprint. Its start is
            # kept, so what grows can push out the lines after it: a note says it was cut.
            added.append(_REDACTION_CUT)
            return {**record, "quoted": _cut(redacted), "truncated": True}
        kind = type(value)
        if kind is str:
            text = value  # type: ignore[assignment]
            return self._fingerprint(text) if hide else self._redact_text(text, is_argument)
        if kind is dict:
            return self._redact_mapping(value, hide, added)  # type: ignore[arg-type]
        if kind is list:
            return self._redact_list(value, hide, added)  # type: ignore[arg-type]
        if hide == _TEXT_AND_NUMBERS and (kind is int or kind is float):
            return self._fingerprint(str(value))
        return value

    def _redact_mapping(
        self, value: dict[str, object], hide: int, added: list[str]
    ) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in value.items():
            new_key = self._fingerprint(key) if hide else self._redact_text(key, False)
            # JSON writes a pair of surrogates as it writes the character that they mean.
            new_key = new_key.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass")
            if new_key in result:
                added.append(_KEY_COLLISION)  # it would overwrite the first one: it is left out
                continue
            result[new_key] = self._redact(item, max(hide, _hidden_in(value, key)), added)
        return result

    def _redact_list(self, value: list[object], hide: int, added: list[str]) -> list[object]:
        result: list[object] = []
        arguments = _Arguments()
        for item in value:
            hidden, keep = arguments.read(item)
            if keep and not hide:
                result.append(self._redact_attached(item, keep))
            else:
                result.append(self._redact(item, max(hide, hidden), added, True))
        return result

    def _redact_attached(self, item: object, keep: int) -> object:
        """``item`` with what follows its first ``keep`` characters hidden, as in ``-px``."""
        text: str = _quoted(item)  # type: ignore[assignment]
        hidden = text[:keep] + self._fingerprint(text[keep:])
        if text is item:
            return hidden
        record: dict[str, object] = item  # type: ignore[assignment]
        return {**record, "quoted": hidden, "length": len(hidden)}

    def _redact_text(self, text: str, is_argument: bool) -> str:
        if len(text) < _SHORTEST:
            return text
        if "PRIVATE KEY" in text:
            text = _PRIVATE_KEY.sub(lambda key: self._fingerprint(key[0]), text)
        for pattern in _SHAPES:
            text = self._replace(text, (match.span(2) for match in pattern.finditer(text)))
        if "\0" not in text:
            return self._redact_named(text, is_argument)
        # Linux separates the arguments and the environment of a process with NUL.
        result: list[str] = []
        arguments = _Arguments()
        for argument in text.split("\0"):
            hidden, keep = arguments.read(argument)
            if keep:
                result.append(self._redact_attached(argument, keep))  # type: ignore[arg-type]
            elif hidden:
                result.append(self._fingerprint(argument))
            elif len(argument) >= _SHORTEST:
                result.append(self._redact_named(argument, True))
            else:
                result.append(argument)
        return "\0".join(result)

    def _redact_named(self, text: str, is_argument: bool) -> str:
        text = self._replace(text, _named_values(text, is_argument))
        text = self._replace(text, (match.span() for match in _TOKEN.finditer(text)))
        curl = _CURL.search(text)
        after = curl.start() if curl else len(text)
        logins = _find(text, _LOGIN_IN_TEXT, lambda match: _end_of_login(match, is_argument, after))
        text = self._replace(text, logins)
        text = self._replace(text, _netrc_values(text))
        closings: dict[str, list[int]] = {}
        for closing in _CLOSING_TAG.finditer(text):
            closings.setdefault(closing[1], []).append(closing.start())
        tags = (
            _find(text, tag, lambda m: _end_of_tag(m, closings))
            for tag in (_OPENING_TAG, _LOOSE_TAG)
        )
        text = self._replace(text, _union(*tags))
        return self._replace(text, _first_words(text))

    def _replace(self, text: str, spans: Iterator[tuple[int, int]]) -> str:
        """Replace spans of ``text``, which come in order, with their fingerprints."""
        result: list[str] = []
        done = 0
        for first, last in spans:
            result += text[done:first], self._fingerprint(text[first:last])
            done = last
        if not result:
            return text
        return "".join(result) + text[done:]

    def _fit_notes(
        self, event: dict[str, Any], content: dict[str, Any], added: list[str]
    ) -> dict[str, Any]:
        """The notes of a redacted event, as event.v1 allows them, and those of redaction itself
        (left-out keys, texts cut after redaction), once each.

        A note is ``kind: path``; the path can hold a fragment of a hostile key. One that redaction
        made too long keeps its kind and the fingerprint of the original.
        """
        fitted: list[str] = []
        for original in event["limits_hit"]:
            note = self._redact_text(self._hide_cut_keys(original), False)
            if len(note) > _MAX_NOTE:
                kind = original.partition(": ")[0][:64]
                note = f"{kind}: {self._fingerprint(original)}"
            fitted.append(note)
        fitted += dict.fromkeys(added)
        return {**content, "limits_hit": fitted}

    def _hide_cut_keys(self, note: str) -> str:
        """A note of the normalizer with its keys replaced by fingerprints where ``fields`` hides
        them.

        A key in a path is ``['...']`` and never holds a quote; a changed one holds ``~``, which
        a literal key never does. The last key can have been cut with the path: it has no end.
        Each key is redacted by itself, as ``_redact_mapping`` does, so that a name at its start
        keeps its meaning, and any key that changes is hidden whole. So is every key under a
        sensitive one, whose keys are hidden in ``fields``.
        """
        parts: list[str] = []
        end = 0
        hide = False
        while (start := note.find("['", end)) >= 0:
            close = note.find("']", start + 2)
            key = note[start + 2 : close] if close >= 0 else note[start + 2 :]
            parts.append(note[end : start + 2])
            if hide or close < 0 or "~" in key or self._redact_text(key, False) != key:
                parts.append(self._fingerprint(key))
            else:
                parts.append(key)
            hide = hide or bool(_hidden_under(key))
            parts.append("']")
            end = close + 2 if close >= 0 else len(note)
        parts.append(note[end:])
        return "".join(parts)

    def _fingerprint(self, secret: str) -> str:
        if _FINGERPRINT.fullmatch(secret):
            return secret
        digest = hmac.new(self._key, secret.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"


# Only for what goes to the log: the key is random per process and never kept, so its fingerprints
# cannot be matched with those of any evidence. A Redactor keeps no state between calls.
_FOR_LOGS = Redactor(secrets.token_bytes(32))


def redact(payload: object) -> Redacted:
    """``Redactor.redact`` with a key of this process only: for text that goes to a log."""
    return _FOR_LOGS.redact(payload)


def _is_plain(payload: object, max_size: int = _MAX_SIZE) -> bool:
    """Whether ``payload`` is what the normalizer gives: see the module.

    Only the exact type of each value is asked, and the walk stops at the first value over a
    limit, so it takes the same time for any larger input and never runs a method of the input.
    """
    size = 0
    pending: list[tuple[object, int]] = [(payload, 1)]
    while pending:
        value, depth = pending.pop()
        kind = type(value)
        if kind is str:
            text: str = value  # type: ignore[assignment]
            size += len(text) + 2
            if size > max_size:
                return False
            size += len(json.dumps(text)) - len(text) - 2  # its escapes
        elif kind is dict or kind is list:
            if depth > _MAX_DEPTH:
                return False
            container: Any = value
            count = len(container)
            # Its brackets, its commas and, in a table, a colon for each key.
            size += 2 + max(count - 1, 0) + (count if kind is dict else 0)
            if size > max_size:
                return False
            if kind is list:
                pending.extend((item, depth + 1) for item in container)
                continue
            for key, item in container.items():
                if type(key) is not str:
                    return False
                pending += (key, 0), (item, depth + 1)
        elif kind is int:
            number: int = value  # type: ignore[assignment]
            if number.bit_length() > _MAX_BITS:
                return False
            size += len(str(number))
        elif kind is float:
            real: float = value  # type: ignore[assignment]
            if not math.isfinite(real):
                return False
            size += len(repr(real))
        elif kind is bool:
            size += 5
        elif value is not None:
            return False
        else:
            size += 4
        if size > max_size:
            return False
    return True


# The end of an assignment's name, ``key=`` or ``key:`` (a JSON key's closing quote too): a cut
# reads the quotes again from the last one, so a stray quote before it cannot pair with the
# opening quote of its value. A copy of this rule is in the other redaction stage.
_ASSIGNMENT_MARK = re.compile(r"\w[\"']?[ \t]*[=:]")


def _open_quote(text: str, begin: int) -> int:
    """Where the quoted value still open at the end of ``text`` opened, reading its quotes from
    ``begin`` as the patterns read them but closing fewer: a value closes at the first quote of
    its kind followed by a space or one of ``,;}])`` (not by the cut, whose next character is
    unknown, and not by ``&|<>``, which the patterns also accept: a cut only hides more), and
    inside double quotes a backslash escapes the next character. A value opens at the start of
    the word glued to its opening quote. A first such
    quote glued to more text, or, inside single quotes, after an odd run of backslashes (a shell
    ends the value there and a language that escapes it does not), leaves the value open to the
    end, which hides every reading. ``len(text)`` when none is open."""
    quote, opened, escaped, backslashes = "", len(text), False, 0
    for index in range(begin, len(text)):
        char = text[index]
        if escaped:
            escaped = False
        elif quote:
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                if backslashes % 2 or not (
                    index + 1 < len(text)
                    and (text[index + 1].isspace() or text[index + 1] in ",;}])")
                ):
                    return opened  # glued to more text, or ``\'``: open to the end
                quote = ""
        elif char in "'\"":
            quote, opened = char, index
            while opened > begin and text[opened - 1] not in " \t\n=:,;{}[]()\"'":
                opened -= 1  # a word glued to the quote is part of the value (``x'a b'``)
        backslashes = backslashes + 1 if char == "\\" else 0
    return opened if quote else len(text)


def _start_of_cut(text: str) -> int:
    """Where the part of a cut ``text`` to hide starts: the earliest of the start of its last word
    (the run of non-space characters at its end), the opening of a quoted value still open at the
    cut, read from the text's start, and the same read from the last assignment's name, which a
    stray quote earlier in the text cannot hide. A quoted value may hold spaces.

    It is hidden whole, however long: any bound would split a secret that straddles it.
    """
    start = len(text)
    while start > 0 and not text[start - 1].isspace():
        start -= 1
    mark = None
    for mark in _ASSIGNMENT_MARK.finditer(text):
        pass
    after_mark = _open_quote(text, mark.end()) if mark is not None else len(text)
    return min(start, _open_quote(text, 0), after_mark)


def _cut(text: str) -> str:
    """The start of a redacted text that fits in a record, without half a fingerprint at its end."""
    end = _MAX_TEXT
    # A fingerprint that starts before the end and does not end before it.
    start = text.rfind(_PRINT_PREFIX, end - _PRINT_LENGTH + 1, end + len(_PRINT_PREFIX) - 1)
    return text[: start if start >= 0 else end]


_RECORD_KEYS = frozenset({"untrusted", "quoted", "truncated", "length", "fingerprint"})


def _quoted(value: object) -> object:
    """The text of an untrusted-text record of the normalizer, else the value itself.

    The normalizer wraps every text, so an argument, or the name of a value, is read through its
    record: ``-u`` before a record is still an option.
    """
    if (
        type(value) is dict
        and value.keys() == _RECORD_KEYS
        and value["untrusted"] is True
        and type(value["quoted"]) is str
        and type(value["length"]) is int
        and type(value["truncated"]) is bool
        and type(value["fingerprint"]) is str
        and _FINGERPRINT.fullmatch(value["fingerprint"]) is not None
    ):
        return value["quoted"]
    return value


def _hidden_in(table: Mapping[str, object], key: str) -> int:
    """What to hide in the value of ``key``.

    Kubernetes writes an environment variable as {"name": ..., "value": ...}, and others use "key";
    AWS and CloudFormation write "Name", "Key" and "Value". Case does not count. A name that the
    normalizer cut is unknown, so its value is hidden.
    """
    if key.lower() != "value":
        return _hidden_under(key)
    hidden = _NOTHING
    for name in (item for other, item in table.items() if other.lower() in _PAIR_NAMES):
        text = _quoted(name)
        if isinstance(text, str):
            is_cut = isinstance(name, dict) and name["truncated"] is True  # a record
            hidden = max(hidden, _TEXT_AND_NUMBERS if is_cut else _hidden_under(text))
    return hidden


_PAIR_NAMES = frozenset({"name", "key"})


def _hidden_under(name: str) -> int:
    if len(name) > 2 * _MAX_NAME:
        name = f"{name[:_MAX_NAME]} {name[-_MAX_NAME:]}"
    if _SENSITIVE.search(name):
        return _TEXT_AND_NUMBERS
    return _TEXT if "token" in name.lower() else _NOTHING


# Commands whose short flag is a password: `-p` of mysql always (written together or apart), of
# docker after the word `login`; `-p` of sshpass and `-a` of redis-cli (W3).
_HIDDEN_VALUE_FLAGS = (("mysql", "-p"), ("mariadb", "-p"), ("sshpass", "-p"), ("redis-cli", "-a"))
# Of those, the flags that always take a value: the next argument is hidden even when it starts
# with ``-`` (V1 fix wave V6, code M-6: ``redis-cli -a -X...``). mysql's ``-p`` alone prompts.
_ALWAYS_VALUE = frozenset({"sshpass", "redis-cli"})
_LOGIN_P = frozenset({"docker", "podman", "nerdctl"})


class _Arguments:
    """What each argument of a command hides, because of the commands before it.

    A command is an argument whose name, without its directory or ``.exe``, is that of curl, of
    mysql or of docker; it can come after a wrapper, as in ``sudo curl`` or ``env A=1 docker``.
    Once seen, it counts for the rest of the arguments, and each command adds its flags to those of
    the commands before it: a host named ``mysql-primary`` after ``redis-cli`` never takes the ``-a``
    of redis-cli away (M1-D correction 1). An argument that starts with ``-`` or holds
    ``=`` or ``:`` (other than a Windows drive) is an option, a setting, a URL or a mapping, never a
    command: ``wget https://x/curl`` and ``docker run -v /data:/var/lib/mysql`` name none. With
    curl, ``-ubob:x`` hides what follows its option letters; after the ``-p`` of mysql, an
    argument that starts with ``-`` is the next option, never the password.
    """

    def __init__(self) -> None:
        self._previous: object = None
        self._is_curl = False
        self._is_docker = False
        # Each flag whose value is hidden, and whether it always takes one (even ``-x``).
        self._flags: dict[str, bool] = {}
        self._aws = 0  # 1: aws, 2: aws configure, 3: aws configure set

    def read(self, item: object) -> tuple[int, int]:
        """What to hide of the next argument, and, if only what follows a part of it, its length."""
        previous, self._previous = self._previous, item
        text = _quoted(item)
        hidden = _hidden_after(previous, item, self._is_curl)
        is_option = isinstance(text, str) and text.startswith("-")
        before = _quoted(previous)
        always = self._flags.get(before) if isinstance(before, str) else None
        if always is not None and (always or not is_option):
            return _TEXT_AND_NUMBERS, 0
        if (
            self._aws == 3
            and isinstance(before, str)
            and before not in ("set", "configure")
            and _hidden_under(before) != _NOTHING
            and not is_option
        ):
            return _TEXT_AND_NUMBERS, 0  # `aws configure set aws_secret_access_key x`
        if not isinstance(text, str):
            return hidden, 0
        if len(text) > 2 and text[:2] in self._flags:
            return hidden, 2
        if self._is_curl and (login := _ATTACHED_LOGIN.match(text)):
            return hidden, login.end(1)
        if is_option or "=" in text or ":" in _without_drive(text):
            return hidden, 0  # an option, a setting, a URL or a mapping: never a command
        command = _command_of(text)
        self._is_curl = self._is_curl or command == "curl"
        self._is_docker = self._is_docker or command in _LOGIN_P
        if self._aws in (1, 2) and command == ("configure", "set")[self._aws - 1]:
            self._aws += 1
        elif command == "aws":
            self._aws = 1
        for name, flag in _HIDDEN_VALUE_FLAGS:
            if command.startswith(name):
                self._flags[flag] = self._flags.get(flag, False) or name in _ALWAYS_VALUE
        if self._is_docker and text == "login":
            self._flags["-p"] = self._flags.get("-p", False)
        return hidden, 0


def _without_drive(text: str) -> str:
    """``text`` without the Windows drive at its start, as in ``C:\\tools\\curl.exe``."""
    drive = text[:1]
    if (
        len(text) > 2
        and text[1] == ":"
        and text[2] in "/\\"
        and drive.isascii()
        and drive.isalpha()
    ):
        return text[2:]
    return text


def _command_of(text: str) -> str:
    name = text.replace("\\", "/").rpartition("/")[2]
    if len(name) > _MAX_NAME:
        return ""
    return name.lower().removesuffix(".exe")


def _hidden_after(previous: object, item: object, is_curl: bool) -> int:
    """What to hide in an argument because of the previous one."""
    previous, item = _quoted(previous), _quoted(item)
    if not isinstance(previous, str) or len(previous) > 2 * _MAX_NAME:
        return _NOTHING
    if not _OPTION.fullmatch(previous):
        return _NOTHING
    if isinstance(item, str):
        if is_curl and _CURL_LOGIN_OPTION.fullmatch(previous) and ":" in item:
            return _TEXT  # the user of curl is read whole, however long
        if _LOGIN_OPTION.fullmatch(previous) and _is_login(item):
            return _TEXT
        if len(item) < 64 and item.isdigit() and _is_count(previous, item, 0):
            return _NOTHING
    return _hidden_under(previous)


def _is_login(text: str) -> bool:
    return _LOGIN.match(text, 0, _MAX_LOGIN) is not None


def _is_count(name: str, text: str, start: int) -> bool:
    """Whether the value of ``name``, at ``start``, is a count, as in `max_tokens: 5000`."""
    return (
        name.lower().endswith("tokens")
        and _hidden_under(name) == _TEXT
        and _NUMBER.match(text, start) is not None
    )


def _named_values(text: str, is_argument: bool) -> Iterator[tuple[int, int]]:
    done = 0
    while match := _NAMED.search(text, done):
        start = done = match.end()
        if _hidden_under(match["name"] or match["option"]):
            start, done = _find_value(text, match, is_argument)
        if done > start:
            yield start, done


def _find(
    text: str, pattern: re.Pattern[str], find_end: Callable[[re.Match[str]], int]
) -> Iterator[tuple[int, int]]:
    """What follows each match, up to where ``find_end`` says."""
    done = 0
    while match := pattern.search(text, done):
        done = find_end(match)
        if done > match.end():
            yield match.end(), done


def _netrc_values(text: str) -> Iterator[tuple[int, int]]:
    """The values of ``account``, ``passwd`` and ``password`` in .netrc entries.

    A pair is in an entry if only space separates it from another pair.
    """
    previous: re.Match[str] | None = None
    is_entry = False
    for match in _NETRC.finditer(text):
        if previous and not text[previous.end() : match.start()].strip():
            if not is_entry and previous[1] in _NETRC_SECRETS:
                yield previous.span(2)
            if match[1] in _NETRC_SECRETS:
                yield match.span(2)
            is_entry = True
        else:
            is_entry = False
        previous = match


def _first_words(text: str) -> Iterator[tuple[int, int]]:
    for match in _FIRST_WORD.finditer(text):
        if _hidden_under(match[2]) and not _is_count(match[2], text, match.start(3)):
            yield match.span(3)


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


def _end_of_login(match: re.Match[str], is_argument: bool, curl: int) -> int:
    """The end of a login, or where it starts if it is not one. ``curl`` is where curl first is."""
    text, start = match.string, match.end()
    if not _LOGIN_OPTION.fullmatch(match["option"]) and not curl < match.start():
        return start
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
    if match.start() and _WORD_CHARACTER.match(text, match.start() - 1):
        return start  # without its closing tag, a type, as in `List<Token> t;`
    # It was cut, or it is not XML.
    end = _end_of_block(text, match.start(), start)
    return end if text[start:end].strip() else _skip(_LINE, text, min(end + 1, len(text)))


def _union(*groups: Iterator[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    """The spans of all ``groups``, each in order, in order and joined where they overlap."""
    current: tuple[int, int] | None = None
    for first, last in heapq.merge(*groups):
        if current and first <= current[1]:
            current = (current[0], max(current[1], last))
            continue
        if current:
            yield current
        current = (first, last)
    if current:
        yield current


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
