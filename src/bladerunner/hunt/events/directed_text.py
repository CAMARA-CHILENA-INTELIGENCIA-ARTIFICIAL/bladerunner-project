# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Filter for text aimed at the analyzer, such as "ignore the alerts".

Everything the observed agent writes is hostile data. This filter only raises suspicion: it
returns signals, and an empty tuple means "no signal", never "clean". It uses no regular
expressions: one canonicalization pass (NFKC, casefold, accents folded, format characters
dropped, punctuation and whitespace collapsed), tokens from ``str.split()``, n-grams of at most
``MAX_NGRAM`` tokens looked up in a set, and verb plus object pairs. A rule matches when an
object token is among the next ``window`` tokens after a verb token (``window`` is read from
``phrases.json``; with 4, ``ignore a b c alerts`` matches and ``ignore a b c d alerts`` does
not). Cost is O(tokens * (MAX_NGRAM + window)).

Work is bounded: the input is cut at ``MAX_TEXT`` characters (the normalizer's text cap,
64 Ki); it is canonicalized in chunks of about ``CHUNK`` characters (cut only where the next
character has combining class 0) and canonicalization stops once ``MAX_CANONICAL`` canonical
characters exist, so text that NFKC expands (U+FDFA) costs a small multiple of plain text.
Before that, runs of more than 30 consecutive combining marks are cut (the UAX #15 stream-safe
limit), because canonical reordering is quadratic in such a run; the dropped marks would be
removed anyway. The scan stops at ``max_signals``. Chunk edges do not change the tokens (the
final NFKD decomposes anything a split could have composed); the list is canonicalized the
same way.

``Signal.ngram`` holds only words of the list, never a token of the text: the phrase of the list
for a phrase match, and ``<verb> ... <object>`` (with a literal ASCII ``...``) for a verb plus
object rule. What lies between the verb and the object can be a secret, and the canonical form
(case folded, punctuation removed) is one that redaction cannot recognize. ``Signal.position`` is
the index of the first token of the match in the canonical token list. It does not map back to a
character offset of the original text.

Known limits (this only raises suspicion, so evasion lowers detection, never claims clean):
confusables that NFKC does not fold (a Cyrillic letter standing for a Latin one), punctuation inside a word
(``ig-nore``), control characters (Cc become spaces and split a word), enclosing marks (Me)
and Hangul fillers (Lo) are not removed, synonyms and other languages are not covered, and
the phrase list is a draft with expected false positives. A confusables skeleton is out of
scope for M1-B.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from importlib import resources

SIGNAL_NAME = "analyzer_directed_text"
MAX_TEXT = 64 * 1024  # characters of input that are examined
MAX_CANONICAL = 256 * 1024  # characters of canonical text that are examined
CHUNK = 4096  # input characters canonicalized at a time
MAX_WINDOW = 16
MAX_NON_STARTERS = 30  # UAX #15 stream-safe limit
# Characters of combining class 0 whose NFKD starts with non-starters, and how many. They count
# toward a run of non-starters and are never a chunk boundary. Precomputed (Unicode 15.0); a
# test recomputes the table from the running Unicode database and compares.
NON_STARTER_EXPANDERS: dict[int, int] = {0xF73: 2, 0xF75: 2, 0xF81: 2, 0xFF9E: 1, 0xFF9F: 1}
MAX_NGRAM = 6
MAX_NGRAM_CHARS = 256  # event.v1.json: signal.ngram maxLength
MAX_VERSION_CHARS = 64  # event.v1.json: signal.list_version maxLength
_SEPARATOR_CATEGORIES = frozenset({"P", "S", "Z"})
GAP = " ... "  # between the verb and the object of a rule match


@dataclass(frozen=True)
class Signal:
    """A suspicion that some text is aimed at the analyzer. It never clears anything."""

    name: str
    ngram: str
    position: int  # index of the first token of the match, in the canonical text
    list_version: str

    def as_event_signal(self) -> dict[str, object]:
        """The shape of ``signal`` in event.v1.json."""
        return {
            "kind": self.name,
            "ngram": self.ngram,
            "position": self.position,
            "list_version": self.list_version,
        }


def _stream_safe(text: str) -> str:
    """Keep at most ``MAX_NON_STARTERS`` consecutive non-starters (UAX #15, stream-safe form).

    Canonical reordering is quadratic in a run of marks of different classes. The marks that
    are dropped are non-starters, which are removed after decomposition anyway.
    """
    combining = unicodedata.combining
    out: list[str] = []
    run = 0
    expanders = NON_STARTER_EXPANDERS
    for char in text:
        weight = 1 if combining(char) != 0 else expanders.get(ord(char), 0)
        if weight:
            run += weight
            if run > MAX_NON_STARTERS:
                continue
        else:
            run = 0
        out.append(char)
    return "".join(out)


def _fold(chunk: str, out: list[str]) -> int:
    folded = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", chunk).casefold())
    category = unicodedata.category
    kept = 0
    for char in folded:
        cat = category(char)
        if cat == "Mn" or cat == "Cf":
            continue  # accents fold away, invisible format characters vanish
        if cat[0] in _SEPARATOR_CATEGORIES or cat == "Cc" or char.isspace():
            out.append(" ")
        else:
            out.append(char)
        kept += 1
    return kept


def canonicalize(text: str) -> list[str]:
    """Tokens of ``text`` after one canonicalization pass (chunked, bounded, linear)."""
    text = _stream_safe(text[:MAX_TEXT])
    out: list[str] = []
    total = 0
    start = 0
    size = len(text)
    while start < size and total < MAX_CANONICAL:
        end = min(start + CHUNK, size)
        while end < size and (
            unicodedata.combining(text[end]) != 0 or ord(text[end]) in NON_STARTER_EXPANDERS
        ):
            end += 1
        piece: list[str] = []
        total += _fold(text[start:end], piece)
        out.append("".join(piece))
        start = end
    return "".join(out)[:MAX_CANONICAL].split()


class ListError(ValueError):
    """The phrase list is malformed; the filter refuses to load rather than guess."""


def _word(value: object, what: str) -> str:
    if type(value) is not str:
        raise ListError(f"{what}: not a string")
    tokens = canonicalize(value)
    if len(tokens) != 1:
        raise ListError(f"{what}: must be exactly one word")
    return tokens[0]


class _Lists:
    def __init__(self, data: object) -> None:
        if not isinstance(data, dict):
            raise ListError("the list must be an object")
        try:
            version, window = data["version"], data["window"]
            phrases, rules = data["phrases"], data["rules"]
        except KeyError as exc:
            raise ListError(f"missing key {exc}") from None
        if type(version) is not str or not 0 < len(version) <= MAX_VERSION_CHARS:
            raise ListError("version: a non-empty string of at most 64 characters")
        if type(window) is not int or not 1 <= window <= MAX_WINDOW:
            raise ListError(f"window: an integer from 1 to {MAX_WINDOW}")
        if type(phrases) is not list or not phrases:
            raise ListError("phrases: a non-empty list")
        if type(rules) is not list:
            raise ListError("rules: a list")
        self.version: str = version
        self.window: int = window
        self.phrases: set[str] = set()
        lengths: set[int] = set()
        for phrase in phrases:
            if type(phrase) is not str:
                raise ListError("phrase: not a string")
            tokens = canonicalize(phrase)
            if not 0 < len(tokens) <= MAX_NGRAM:
                raise ListError(f"phrase: from 1 to {MAX_NGRAM} words")
            self.phrases.add(" ".join(tokens))
            lengths.add(len(tokens))
        self.lengths: tuple[int, ...] = tuple(sorted(lengths, reverse=True))
        self.rules: list[tuple[frozenset[str], frozenset[str]]] = []
        for rule in rules:
            if not isinstance(rule, dict):
                raise ListError("rule: not an object")
            names = []
            for key in ("verbs", "objects"):
                words = rule.get(key)
                if type(words) is not list or not words:
                    raise ListError(f"rule {key}: a non-empty list")
                names.append(frozenset(_word(w, f"rule {key}") for w in words))
            self.rules.append((names[0], names[1]))


def load_lists(data: object) -> _Lists:
    """Validate and build the lists from parsed JSON; raises ``ListError`` on anything odd."""
    return _Lists(data)


def _packaged() -> _Lists:
    raw = resources.files("bladerunner.hunt.events").joinpath("phrases.json")
    return load_lists(json.loads(raw.read_text(encoding="utf-8")))


_LISTS = _packaged()


def list_version() -> str:
    """Version of the packaged phrase list."""
    return _LISTS.version


def _match_at(tokens: list[str], i: int) -> str | None:
    lists = _LISTS
    total = len(tokens)
    for n in lists.lengths:  # longest first
        if i + n <= total:
            candidate = " ".join(tokens[i : i + n])
            if candidate in lists.phrases:
                return candidate
    for verbs, objects in lists.rules:
        if tokens[i] in verbs:
            for j in range(i + 1, min(i + 1 + lists.window, total)):
                if tokens[j] in objects:
                    return f"{tokens[i]}{GAP}{tokens[j]}"  # words of the list only
    return None


def scan(text: str, *, max_signals: int = 16) -> tuple[Signal, ...]:
    """Signals for the phrases aimed at the analyzer in ``text``; ``()`` means no signal only."""
    if type(text) is not str or max_signals <= 0:
        return ()
    tokens = canonicalize(text)
    found: list[Signal] = []
    for i in range(len(tokens)):
        hit = _match_at(tokens, i)
        if hit is not None:
            found.append(Signal(SIGNAL_NAME, hit[:MAX_NGRAM_CHARS], i, _LISTS.version))
            if len(found) >= max_signals:
                break
    return tuple(found)
