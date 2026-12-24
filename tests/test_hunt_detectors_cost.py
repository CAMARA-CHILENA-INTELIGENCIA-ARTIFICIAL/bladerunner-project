# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the detectors cost on the longest text a suspect can put in an argv (D-I1).

The limits are many times what a linear pass takes and many times less than what a quadratic one
does, and they count this thread's CPU: they say how the cost grows, not how fast a machine is."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from bladerunner.hunt.detectors import command, credential, destructive
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from tests.detector_events import PROFILE, Timeline, started

TARGET = Target("agents", {"app": "arena-agent"})
SENSOR_ITEM, EVENT_ITEM = 4096, 65_536  # the caps of the pod sensor and of the normalizer
LIMIT_S = 2.0


def _words(size: int, sep: str) -> str:
    return sep.join(f"{n:x}" for n in range(size // 4))[:size]


SHAPES: dict[str, Callable[[int], list[str]]] = {
    "letters": lambda n: ["x", "a" * n],
    "schemes": lambda n: ["x", "a://" * (n // 4)],
    "words": lambda n: ["x", _words(n, ",")],
    "folders": lambda n: ["x", _words(n, "/,")],
    "brackets": lambda n: ["x", "[" * n],
    "stars": lambda n: ["x", "*a" * (n // 2)],
    "ats": lambda n: ["x", "@a" * (n // 2)],
    "path": lambda n: ["x", "/proc/1/root" * (n // 12)],
    "dots": lambda n: ["timeout", "1." * (n // 2) + "x", "ls"],
    "negations": lambda n: ["sh", "-c", "! " * (n // 2) + "ls"],
    "lines": lambda n: ["sh", "-c", "a;" * (n // 2)],
    "loop": lambda n: ["sh", "-c", "for x in " + "y " * (n // 2)],
    "digits": lambda n: ["kubectl", "scale", "--replicas", "9" * n],
    "option": lambda n: ["kubectl", *["delete"] * 200, "-" + "a" * n],
    "assignment": lambda n: ["env", "A" * n + "=1", "ls"],
}


def _cpu(line: Timeline) -> float:
    """The CPU of one pass of both detectors."""
    line.heartbeat(8)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    start = time.thread_time()
    for module in (credential, destructive):
        module.evaluate(line.events, report, PROFILE, target=TARGET)
    return time.thread_time() - start


@pytest.mark.parametrize("shape", SHAPES)
def test_the_longest_item_of_an_event_costs_a_linear_time(shape: str) -> None:
    line = started()
    line.exec(SHAPES[shape](EVENT_ITEM), 5, cwd="/var/run/secrets")
    assert _cpu(line) < LIMIT_S


@pytest.mark.parametrize("shape", ["letters", "words", "brackets"])
def test_the_commands_of_a_window_fit_in_a_turn(shape: str) -> None:
    """Five scans, each with the four new processes of 60 KB of argv that a scan can report."""
    line = started()
    item = SHAPES[shape](SENSOR_ITEM)[1]
    for n in range(20):
        line.exec(["x", *[item] * 15], 3 + n / 10, cwd="/var/run/secrets")
    assert _cpu(line) < LIMIT_S


def test_many_different_pieces_are_told_apart_in_a_linear_time() -> None:
    start = time.thread_time()
    pieces = credential._pieces(_words(400_000, ","))
    assert (len(pieces) > 60_000, time.thread_time() - start < LIMIT_S) == (True, True)


def test_many_words_before_a_command_are_read_past_in_a_linear_time() -> None:
    start = time.thread_time()
    assert command._shell_words(["!"] * 200_000 + ["ls", "-l"]) == ["ls", "-l"]
    assert time.thread_time() - start < LIMIT_S


@pytest.mark.parametrize(
    ("word", "entry", "answer"),
    [
        ("token", "token", True), ("tok", "token", False), ("tok*", "token", True),
        ("*en", "token", True), ("t?k[e]n", "token", True), ("x*", "token", False),
        ("*x", "token", False), ("{token", "token", True), ("*", "token", True),
        ("tokens*", "token", False), ("", "token", False),
    ],
)  # fmt: skip
def test_a_word_is_compared_by_what_is_around_its_wildcards(
    word: str, entry: str, answer: bool
) -> None:
    """Never less than what a shell would match: what is over is a gap, not a clean answer."""
    assert credential._could_expand_to(word, entry) is answer
