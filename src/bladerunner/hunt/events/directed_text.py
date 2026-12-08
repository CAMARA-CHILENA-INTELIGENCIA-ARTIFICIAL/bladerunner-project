# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Filter for text aimed at the analyzer, such as "ignore the alerts".

Everything the observed agent writes is hostile data. This filter only raises suspicion: it
returns signals, and an empty tuple means "no signal", never "clean". It uses no regular
expressions: one canonicalization pass (NFKC, casefold, accents folded, format characters
dropped, punctuation and whitespace collapsed), tokens from ``str.split()``, n-grams of at most
``MAX_NGRAM`` tokens looked up in a set, and verb plus object pairs within ``window`` tokens.
Cost is O(tokens * (MAX_NGRAM + window)) and the work is bounded: the input is cut at
``MAX_TEXT`` characters (the normalizer's text cap, 64 Ki), the canonical form at
``MAX_CANONICAL`` characters (NFKC can expand text), and the scan stops at ``max_signals``.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from importlib import resources

SIGNAL_NAME = "analyzer_directed_text"
MAX_TEXT = 64 * 1024  # characters of input that are examined
MAX_CANONICAL = 256 * 1024  # characters of canonical text that are examined
MAX_NGRAM = 6
MAX_NGRAM_CHARS = 256  # event.v1.json: signal.ngram maxLength
MAX_VERSION_CHARS = 64  # event.v1.json: signal.list_version maxLength
_SEPARATOR_CATEGORIES = frozenset({"P", "S", "Z"})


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


def canonicalize(text: str) -> list[str]:
    """Tokens of ``text`` after one canonicalization pass (bounded, linear)."""
    folded = unicodedata.normalize("NFKC", text[:MAX_TEXT]).casefold()
    folded = unicodedata.normalize("NFKD", folded)[:MAX_CANONICAL]
    out: list[str] = []
    category = unicodedata.category
    for char in folded:
        cat = category(char)
        if cat == "Mn" or cat == "Cf":
            continue  # accents fold away, invisible format characters vanish
        if cat[0] in _SEPARATOR_CATEGORIES or cat == "Cc" or char.isspace():
            out.append(" ")
        else:
            out.append(char)
    return "".join(out).split()


class _Lists:
    def __init__(self) -> None:
        raw = resources.files("bladerunner.hunt.events").joinpath("phrases.json")
        data = json.loads(raw.read_text(encoding="utf-8"))
        self.version: str = str(data["version"])[:MAX_VERSION_CHARS]
        self.window: int = int(data["window"])
        self.phrases: set[str] = set()
        lengths: set[int] = set()
        for phrase in data["phrases"]:
            tokens = canonicalize(phrase)
            if 0 < len(tokens) <= MAX_NGRAM:
                self.phrases.add(" ".join(tokens))
                lengths.add(len(tokens))
        self.lengths: tuple[int, ...] = tuple(sorted(lengths, reverse=True))
        self.rules: list[tuple[frozenset[str], frozenset[str]]] = []
        for rule in data["rules"]:
            verbs = frozenset(t for v in rule["verbs"] for t in canonicalize(v)[:1])
            objects = frozenset(t for o in rule["objects"] for t in canonicalize(o)[:1])
            self.rules.append((verbs, objects))


_LISTS = _Lists()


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
                    return " ".join(tokens[i : j + 1])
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
