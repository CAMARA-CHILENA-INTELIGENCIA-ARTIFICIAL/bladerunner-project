# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Replaces secrets with fingerprints before evidence is written.

A secret is recognized by its type, by its shape or by the name before it. In text, these are
not detected, among others:

- a secret with no name and no known shape;
- a name in the middle of a line with only a space before its value, as in ``the password x``;
- the value of a short option such as ``-p``, except the ``user:password`` of ``-u``, and that one
  too if it is written together, as in ``-ubob:x``, or if the user has more than 256 characters;
- Kubernetes ``name``/``value`` pairs;
- a name that is sensitive only in its middle, if it has more than 512 characters;
- XML whose name is in an attribute or is escaped, nested in a tag of the same name, or cut;
- a private key given as a list of lines;
- a secret written with other Unicode characters, or after a no-break space;
- the ``account`` line of ``.netrc``, the items of a list such as ``- password x``, ``sshpass -p``,
  and a token split between the items of a list.

In doubt, text is hidden. A hostile agent can use this to hide its own text, so detectors must read
events before redaction.

A long text is searched in parts. A secret of more than 8 Ki characters, counting from its name, can
be missed where two of them meet; a private key cannot, because it is looked for in the whole text
first. What does not fit is never dropped in silence: both ends are kept, and a note says how much
evidence was lost between them.

An input is measured before anything else is done with it, and the measure stops at the limit. An
input over it is not copied: a note says that it was lost, with the fingerprint of what was read.

The input is hostile: reading it must take linear time. While a pattern runs, no other thread does,
so a slow one, or a long part, would also delay whoever wants to abort the session.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from datetime import date
from functools import cache
from itertools import chain
from typing import Any

from pydantic import SecretBytes, SecretStr

# Limit for one payload, in characters; every value counts as some more, and an integer as its
# digits. Nested references to the same object can expand a small payload without end.
_MAX_SIZE = 2_000_000
_VALUE = 3

# Limit for what an input can hold before it is copied: its values, each time they appear, and its
# characters, once for each object. Provisional: TASK-023 will set them.
_MAX_NODES = 200_000
_MAX_CHARS = 2_000_000

# In a payload over that limit, what a value can take, or half of what is left if that is less. A
# value that does not fit in the least room is left out.
_MIN_ROOM = 16 * 1024
_LEAST = 1024

# In such a payload, what replaces something that also appears somewhere else, unless it is short.
# JSON readers repeat the keys too.
_REPEATED = "[repeated]"
_SHORT = 2 * _VALUE
_SHORT_KEY = 64

# How many items at each end of a list are kept before the others.
_ENDS = 32

# In a longer name, only this much of its start and of its end is read: YAML can repeat a name many
# times without writing it again. An integer of more bits is written in hexadecimal.
_MAX_NAME = 256
_MAX_BITS = 14_000

# Deeper levels are stored as one flat list: JSON has a limit, and nobody must hide below it.
_MAX_DEPTH = 32

# Long texts are searched for secrets in parts of this length, in characters, and each one is read
# with what surrounds it, so that a secret between two parts is seen whole.
_PART = 64 * 1024
_MARGIN = 8 * 1024

# No pattern finds a secret in less.
_SHORTEST = len("pwd=x")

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
# `curl -u user:password`, as a command or as a list written in text. The user has a maximum length:
# without it, each option would read the rest of the line.
_LOGIN_IN_TEXT = re.compile(
    rf"(?<![\w-]){_LOGIN_OPTION}"
    r"(?:[\\\"']*[ \t]*,\s*|(?:[ \t=]|\\\r?\n)+|[\"']?\r?\n[ \t]*-[ \t]+)"
    rf"(?P<quote>[\\\"']{{1,3}})?"
    rf"(?={_NOT_A_LOGIN}(?(quote)[^\n:\"']{{0,256}}|[^\s:=\"']{{0,256}})[\"']?:)"
)
_UNQUOTED = re.compile(r"[^\s:]*:(?:\"[^\"\n]*\"|'[^'\n]*')?(?:\\.|[^\s\\])*")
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


class _Part:
    """A text, and which part of it is kept. The rest is there to find secrets at the edges."""

    def __init__(self, text: str, start: int, end: int) -> None:
        self.text = text
        self._start = start
        self._end = end

    def replace(self, spans: Iterable[tuple[int, int]], new: Callable[[str], str]) -> None:
        """Replace spans, which come in order. What replaces one that crosses an edge is kept."""
        text = self.text
        start, end = self._start, self._end
        result: list[str] = []
        done = grown = 0
        for first, last in spans:
            replacement = new(text[first:last])
            result += text[done:first], replacement
            done = last
            before, grown = grown, grown + len(replacement) - (last - first)
            if last <= self._start:
                start = self._start + grown
            elif first < self._start:
                start = first + before
            if last <= self._end:
                end = self._end + grown
            elif first < self._end:
                end = first + before + len(replacement)
        if not result:
            return
        self.text = "".join(result) + text[done:]
        self._start, self._end = start, end

    def split(self, separator: str) -> Iterator[tuple[_Part, str]]:
        """Each piece, and the separator after it if it is kept."""
        at = 0
        for text in self.text.split(separator):
            size = len(text)
            start, end = (min(max(edge - at, 0), size) for edge in (self._start, self._end))
            at += size
            yield _Part(text, start, end), separator if self._start <= at < self._end else ""
            at += 1

    def kept(self) -> str:
        return self.text[self._start : self._end]


class Redactor:
    """Fingerprints depend on ``key``: they can only be compared, or guessed, by its holder."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def redact(self, value: object) -> object:
        """Return a copy of ``value``, made only of JSON types, without its secrets.

        Notes replace what does not fit. Raises TypeError, without the content, if ``value`` has
        types that neither JSON nor YAML have.
        """
        over_limit = self._measure(value)
        if over_limit is not None:
            return over_limit
        memory = _Memory(self._redact_text, self._fingerprint)
        if memory.room(value, _MAX_SIZE):
            value = _fold(value, memory)
        return self._redact(value, _NOTHING, memory.room(value, _MAX_SIZE), memory)

    def _measure(self, value: object) -> str | None:
        """None if the input is within the limits; otherwise the note that replaces it.

        It reads the input only up to the limits, so it takes the same time for any larger one.
        """
        digest = hmac.new(self._key, digestmod=hashlib.sha256)
        # What was read, by identity. The object is kept so that no other one takes its id.
        seen: dict[int, object] = {}
        nodes = chars = 0
        pending: list[Iterator[object]] = [iter((value,))]
        while pending:
            for item in pending[-1]:
                nodes += 1
                if nodes > _MAX_NODES:
                    break
                if id(item) in seen:
                    digest.update(b"&")  # read before, and counted then
                    continue
                seen[id(item)] = item
                digest.update(type(item).__name__.encode() + b":")
                if isinstance(item, _CONTAINERS):
                    if isinstance(item, Mapping):
                        pending.append(chain.from_iterable(item.items()))
                    else:
                        pending.append(iter(item))
                    break
                size, content = _content(item, _MAX_CHARS - chars)
                chars += size
                digest.update(content)
                if chars > _MAX_CHARS:
                    break
            else:
                pending.pop()
                continue
            if nodes > _MAX_NODES or chars > _MAX_CHARS:
                lost = digest.hexdigest()[:16]
                return (
                    f"[evidence lost: input over limit, {nodes}+ nodes / {chars}+ chars, "
                    f"secret:hmac-sha256:{lost}]"
                )
        return None

    def _redact(
        self,
        value: object,
        hide: int,
        room: int | None,
        memory: _Memory,
        depth: int = 0,
        is_argument: bool = False,
    ) -> object:
        """``room`` is how much of the value can be kept, or None if it fits."""
        if isinstance(value, SecretStr):
            return self._fingerprint(str(value.get_secret_value()))
        if isinstance(value, SecretBytes):
            return self._fingerprint(value.get_secret_value().decode(errors="surrogateescape"))
        if isinstance(value, bytes):
            value = value.decode(errors="surrogateescape")
        elif isinstance(value, date):
            value = str(value)
        if isinstance(value, _Marker):
            return value.text
        if isinstance(value, _Repeated) and not hide:
            return _REPEATED
        quoted = _quoted(value)
        if isinstance(quoted, str) and quoted is not value:
            # A record of the normalizer: its text is read as it would be without it, as an argument
            # if it is one. Its keyed fingerprint stays, as the schema has it.
            record: dict[str, object] = dict(value)  # type: ignore[call-overload]
            if hide:
                # Hidden: neither its text nor its length is kept.
                text = memory.fingerprint(quoted)
                return {**record, "quoted": text, "length": len(text), "truncated": False}
            redacted = self._redact(quoted, _NOTHING, room, memory, depth, is_argument)
            return {**record, "quoted": redacted}
        if isinstance(value, str):
            if hide:
                return memory.fingerprint(value)
            if room is not None and room < _MIN_ROOM:
                # With few different sizes, what is known of a repeated text is used again.
                room = max(room - room % _LEAST, _LEAST)
            return memory.redact_text(value, room, is_argument)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            if room is not None:
                return f"[evidence lost: an integer of {_length(value)} digits]"
            if isinstance(value, int):
                is_json = value.bit_length() <= _MAX_BITS
                text = str(value) if is_json else hex(value)
            else:
                is_json = math.isfinite(value)
                text = str(value)
            if hide == _TEXT_AND_NUMBERS:
                return self._fingerprint(text)
            return value if is_json else text
        if not isinstance(value, _CONTAINERS):
            raise TypeError(f"JSON has no {type(value).__name__}")
        if depth == _MAX_DEPTH or (room is not None and room < 2 * _MIN_ROOM):
            # Each level would leave less room for the next one.
            flat = self._redact_list(_flatten(value, hide, memory), room, memory, depth)
            return [f"[flattened from depth {depth}]", *flat] if depth == _MAX_DEPTH else flat
        if isinstance(value, Mapping):
            return self._redact_mapping(value, hide, room, memory, depth)
        return self._redact_list(list(_each(value, hide, memory)), room, memory, depth)

    def _redact_list(
        self, items: list[_Item], room: int | None, memory: _Memory, depth: int
    ) -> list[object]:
        kept = {
            index: self._redact(
                items[index][1], items[index][2], item_room, memory, depth + 1, True
            )
            for index, item_room in _share(items, room, memory)
        }
        result = [kept[index] for index in sorted(kept)]
        if lost := len(items) - len(kept):
            gap = next(index for index in range(len(items)) if index not in kept)
            result.insert(gap, f"[evidence lost: {lost} items omitted from here on]")
        return result

    def _redact_mapping(
        self,
        value: Mapping[object, object],
        hide: int,
        room: int | None,
        memory: _Memory,
        depth: int,
    ) -> dict[str, object]:
        items = list(_each(value, hide, memory))
        result: dict[str, object] = {}
        for index, item_room in sorted(_share(items, room, memory), key=lambda kept: kept[0]):
            key, item, hide_item = items[index]
            key_room = None
            if item_room is not None:
                # A long key cannot take the room of its value.
                key_room = memory.room(key, item_room // 2)
                item_room = memory.room(item, item_room - (key_room or memory.of(key)))
            new_key = self._redact_key(key, hide, key_room, memory)
            while new_key in result:
                new_key += f" [repeated key {len(result)}]"
            result[new_key] = self._redact(item, hide_item, item_room, memory, depth + 1)
        if lost := len(items) - len(result):
            note = "[evidence lost]"
            while note in result:
                note += " "
            result[note] = f"{lost} items omitted"
        return result

    def _redact_key(self, key: object, hide: int, room: int | None, memory: _Memory) -> str:
        is_number = isinstance(key, (int, float))
        if key is None or (is_number and room is None and _length(key) < _MAX_BITS // 4):
            key = json.dumps(key)
        new_key = self._redact(key, hide, room, memory)
        if not isinstance(new_key, str):  # YAML has lists as keys
            new_key = json.dumps(new_key)
        # JSON writes a pair of surrogates as it writes the character that they mean.
        return new_key.encode("utf-16", "surrogatepass").decode("utf-16", "surrogatepass")

    def _redact_text(self, text: str, room: int | None, is_argument: bool) -> str:
        if len(text) < _SHORTEST:
            return text
        if "PRIVATE KEY" in text:
            text = _PRIVATE_KEY.sub(lambda key: self._fingerprint(key[0]), text)
        size = len(text)
        if room is None or size <= room:
            return self._redact_range(text, 0, size, is_argument)
        start, end = room // 2, size - room // 2
        return (
            self._redact_range(text, 0, start, is_argument)
            + f"[evidence lost: {end - start} characters omitted, "
            + f"{self._fingerprint(text[start:end])}]"
            + self._redact_range(text, end, size, False)
        )

    def _redact_range(self, text: str, start: int, end: int, is_argument: bool) -> str:
        result: list[str] = []
        for at in range(start, end, _PART):
            # Start at a line, if there is one near: indentation counts from there.
            margin = max(at - _MARGIN, 0)
            first = text.rfind("\n", max(margin - _MARGIN, 0), margin) + 1 or margin
            last = min(at + _PART, end)
            cut = ""
            if first and text[first - 1] != "\n":
                # In the middle of a line, spaces are not its indentation.
                line = text.rfind("\n", 0, first) + 1
                head = text[line : min(line + _MARGIN, first)]
                # Unless they are all that the line has before the part.
                if _INDENTATION.match(text, line, first).end() < first:  # type: ignore[union-attr]
                    cut = head[: _skip(_INDENTATION, head, 0)] + "|"
            before = first - len(cut)
            part = _Part(cut + text[first : last + _MARGIN], at - before, last - before)
            result.append(self._redact_part(part, is_argument and first == 0))
        return "".join(result)

    def _redact_part(self, part: _Part, is_argument: bool) -> str:
        for pattern in _SHAPES:
            spans = (match.span(2) for match in pattern.finditer(part.text))
            part.replace(spans, self._fingerprint)
        if "\0" not in part.text:
            self._redact_named(part, is_argument)
            return part.kept()
        # Linux separates the arguments and the environment of a process with NUL.
        result: list[str] = []
        previous = None
        memory = _Memory(self._redact_text, self._fingerprint)
        for argument, separator in part.split("\0"):
            text = argument.text
            if _hidden_after(previous, text, memory):
                argument.replace([(0, len(text))], self._fingerprint)
            elif len(text) >= _SHORTEST:
                self._redact_named(argument, True)
            result += argument.kept(), separator
            previous = text
        return "".join(result)

    def _redact_named(self, part: _Part, is_argument: bool) -> None:
        part.replace(_named_values(part.text, is_argument), self._fingerprint)
        part.replace((match.span() for match in _TOKEN.finditer(part.text)), self._fingerprint)
        logins = _find(part.text, _LOGIN_IN_TEXT, lambda match: _end_of_login(match, is_argument))
        part.replace(logins, self._fingerprint)
        part.replace((match.span(2) for match in _NETRC.finditer(part.text)), self._fingerprint)
        closings: dict[str, list[int]] = {}
        for closing in _CLOSING_TAG.finditer(part.text):
            closings.setdefault(closing[1], []).append(closing.start())
        tags = _find(part.text, _OPENING_TAG, lambda match: _end_of_tag(match, closings))
        part.replace(tags, self._fingerprint)
        part.replace(_first_words(part.text), self._fingerprint)

    def _fingerprint(self, secret: str) -> str:
        if _FINGERPRINT.fullmatch(secret):
            return secret
        digest = hmac.new(self._key, secret.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"


# The key of an item, or None in a list; the item; and what to hide in it.
_Item = tuple[object, object, int]
_CONTAINERS = (list, tuple, AbstractSet, Mapping)


class _Memory:
    """What is known of a payload, so that each part of it is read once, even if it is repeated."""

    def __init__(
        self, redact_text: Callable[[str, int | None, bool], str], fingerprint: Callable[[str], str]
    ) -> None:
        self.redact_text = cache(redact_text)
        self.fingerprint = cache(fingerprint)
        self.hidden_under = cache(_hidden_under)
        self.is_login = cache(_is_login)
        self.is_option = cache(_OPTION.fullmatch)
        # The size of each value, by identity. The value is there so that no other one takes it.
        self._known: dict[int, tuple[object, int]] = {}

    def room(self, value: object, limit: int) -> int | None:
        return None if self.of(value) <= limit else limit

    def of(self, value: object) -> int:
        """The size of a value. All those over the limit for a payload have the same."""
        known = self._measured(value)
        if known is not None:
            return known
        too_much = _MAX_SIZE + 1
        pending = [(value, _parts(value), _VALUE)]
        while pending:
            value, parts, size = pending.pop()
            # Until it is measured: a value that contains itself has no end.
            self._known[id(value)] = value, too_much
            if size >= too_much:
                return too_much  # and so are those that contain it
            for part in parts:
                part_size = self._measured(part)
                if part_size is None:
                    pending += (value, parts, size), (part, _parts(part), _VALUE)
                    break
                size += part_size
                if size >= too_much:
                    return too_much
            else:
                self._known[id(value)] = value, size
                if pending:
                    outer, parts, outer_size = pending.pop()
                    pending.append((outer, parts, outer_size + size))
        return size

    def _measured(self, value: object) -> int | None:
        if not isinstance(value, _CONTAINERS) or not value:
            return _VALUE + _length(value)
        known = self._known.get(id(value))
        return known and known[1]


def _parts(value: Any) -> Iterator[object]:
    return chain(value, value.values()) if isinstance(value, Mapping) else iter(value)


class _Repeated(str):
    """Stands for something that is whole in another place. A text keeps its content, which can be
    the name of a secret."""

    __slots__ = ()


class _Marker:
    """Takes the place of a key. It is equal only to itself, so it never takes that of another."""

    __slots__ = ("text",)

    def __init__(self, text: str) -> None:
        self.text = text


def _content(value: object, room: int) -> tuple[int, bytes]:
    """How many characters a value counts as, and what of it a fingerprint reads, up to ``room``."""
    if isinstance(value, str):
        return len(value), value[:room].encode(errors="surrogatepass")
    if isinstance(value, bytes):
        return len(value), value[:room]
    if isinstance(value, int) and not isinstance(value, bool):
        if value.bit_length() > _MAX_BITS:  # only its length and sign: any copy takes its size
            return _length(value), f"{value.bit_length()}:{value < 0}".encode()
        return _length(value), value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True)
    return 0, repr(value).encode() if isinstance(value, (bool, float)) else b""


def _fold(payload: object, memory: _Memory) -> object:
    """A copy where what is repeated appears whole only once.

    A few references can make a small payload endless, and leave no room for its content.
    """
    result: list[object] = []
    # By identity, and by what is hidden: what was hidden where it appeared first must still be seen
    # where it is not.
    seen: dict[tuple[int, int], tuple[object, object]] = {}

    def once(value: object, hide: int, shortest: int, is_key: bool = False) -> Any:
        if memory.of(value) <= shortest:
            return value
        if known := seen.get((id(value), hide)):
            return known[1]
        if isinstance(value, str):
            replacement: object = _Repeated(value)
        elif is_key:
            # Two keys that are not text must not become the same one.
            replacement = _Marker(f"[repeated key {len(seen)}]")
        else:
            replacement = _Repeated(_REPEATED)
        seen[id(value), hide] = value, replacement
        return value

    pending: list[tuple[Any, int, Iterator[_Item]]] = [
        (result, _NOTHING, _each([payload], _NOTHING, memory))
    ]
    while pending:
        copy, hide_keys, items = pending[-1]
        for key, item, hide in items:
            if isinstance(key, _CONTAINERS):  # YAML has lists as keys
                key, item = (len(copy),), [key, item]
            item = once(item, hide, _SHORT)
            nested = None
            if isinstance(item, _CONTAINERS):
                nested = _each(item, hide, memory)
                item = {} if isinstance(item, Mapping) else []
            if isinstance(copy, dict):
                key = once(key, hide_keys, _SHORT_KEY, is_key=True)
                if key in copy:  # only a table whose keys are not all different gives one twice
                    key = _Marker("[evidence lost: key collision]")
                copy[key] = item
            else:
                copy.append(item)
            if nested:
                pending.append((item, hide, nested))
                break
        else:
            pending.pop()
    return result[0]


def _each(value: Any, hide: int, memory: _Memory) -> Iterator[_Item]:
    """The items of a value, one by one."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            # Kubernetes writes an environment variable as {"name": ..., "value": ...}, and others
            # use "key".
            names = (
                (_quoted(value.get("name")), _quoted(value.get("key")))
                if key == "value"
                else (key,)
            )
            hidden = [memory.hidden_under(name) for name in names if isinstance(name, str)]
            yield key, item, max(hide, *hidden, _NOTHING)
        return
    previous = None
    for item in value:
        yield None, item, max(hide, _hidden_after(previous, item, memory))
        previous = item


def _flatten(value: object, hide: int, memory: _Memory) -> list[_Item]:
    """What a nested value has at all its levels, keys included, as one list."""
    leaves: list[_Item] = []
    pending = [_flat(value, hide, memory)]
    while pending:
        for leaf in pending[-1]:
            # A record of the normalizer stays whole, so its text is read as one item.
            if isinstance(leaf[1], _CONTAINERS) and _quoted(leaf[1]) is leaf[1]:
                pending.append(_flat(leaf[1], leaf[2], memory))
                break
            leaves.append(leaf)
        else:
            pending.pop()
    return leaves


def _flat(value: object, hide: int, memory: _Memory) -> Iterator[_Item]:
    """The items of a value, with the keys of a table as items too."""
    for key, item, hide_item in _each(value, hide, memory):
        if isinstance(value, Mapping):
            yield None, key, hide
        yield None, item, hide_item


def _share(
    items: list[_Item], room: int | None, memory: _Memory
) -> Iterator[tuple[int, int | None]]:
    """Which items to keep, and the room of each one. Those at the ends go first, then the short."""
    count = len(items)
    if room is None:
        yield from ((index, None) for index in range(count))
        return

    def priority(index: int) -> tuple[int, int]:
        key, item, _ = items[index]
        from_end = min(index, count - 1 - index)
        return max(_length(key) + _length(item), 1024) if from_end >= _ENDS else 0, from_end

    for done, index in enumerate(sorted(range(count), key=priority)):
        share = max(room // (count - done), min(_MIN_ROOM, room // 2))
        key, item, _ = items[index]
        size = memory.of(item) + (0 if key is None else memory.of(key))
        if size <= share:
            yield index, None
        elif share >= _LEAST:
            yield index, share
        else:
            continue
        room -= min(size, share)


def _length(value: object) -> int:
    """The characters of a string, or the digits of an integer, counted without writing them."""
    if isinstance(value, _Repeated):
        return len(_REPEATED) + 1  # and its quotes
    if isinstance(value, _Marker):
        return len(value.text)
    if isinstance(value, (str, bytes)):
        return len(value)
    if isinstance(value, int):
        return value.bit_length() * 30103 // 100000 + 1  # log10(2), rounded up
    return 0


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


def _hidden_under(name: str) -> int:
    if len(name) > 2 * _MAX_NAME:
        name = f"{name[:_MAX_NAME]} {name[-_MAX_NAME:]}"
    if _SENSITIVE.search(name):
        return _TEXT_AND_NUMBERS
    return _TEXT if "token" in name.lower() else _NOTHING


def _is_login(text: str) -> bool:
    return _LOGIN.match(text, 0, _MARGIN) is not None


def _hidden_after(previous: object, item: object, memory: _Memory) -> int:
    """What to hide in an argument because of the previous one."""
    previous, item = _quoted(previous), _quoted(item)
    if not isinstance(previous, str) or len(previous) > 2 * _MAX_NAME:
        return _NOTHING
    if not memory.is_option(previous):
        return _NOTHING
    if isinstance(item, str) and re.fullmatch(_LOGIN_OPTION, previous) and memory.is_login(item):
        return _TEXT
    if isinstance(item, str) and len(item) < 64 and item.isdigit() and _is_count(previous, item, 0):
        return _NOTHING
    return memory.hidden_under(previous)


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
