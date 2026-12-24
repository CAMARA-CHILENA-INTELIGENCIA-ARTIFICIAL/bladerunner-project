# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The log of a process (``bladerunner.log_lines``): nobody waits for it, not even the process that
ends, whoever writes the line and however it does."""

from __future__ import annotations

import ast
import io
import logging
import re
import subprocess  # nosec B404 - this interpreter, fixed argv
import sys
import threading
import time
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from bladerunner import log_lines
from bladerunner.log_lines import LINES, LogLines, installed

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bladerunner"


class Sink:
    """Where the lines go, once ``go`` is set."""

    def __init__(self, stuck: bool = False) -> None:
        self.lines: list[str] = []
        self.go = threading.Event()
        if not stuck:
            self.go.set()

    def __call__(self, level: int, line: str) -> None:
        self.go.wait(60)
        self.lines.append(line)


@pytest.fixture
def stuck() -> Iterator[Sink]:
    sink = Sink(stuck=True)
    try:
        yield sink
    finally:
        sink.go.set()
        assert LINES.drain(10)


# --- the queue ------------------------------------------------------------------------------------


def test_a_line_that_does_not_fit_is_dropped_counted_and_said() -> None:
    sink = Sink(stuck=True)
    lines = LogLines(1, sink)
    kept = [lines.put(logging.WARNING, f"line {n}") for n in range(5)]
    assert False in kept and lines.dropped == kept.count(False)
    sink.go.set()
    assert lines.drain(10)
    found = [re.match(r"(\d+) lines of the log were dropped", line) for line in sink.lines]
    assert sum(int(said[1]) for said in found if said) == lines.dropped  # all of them, once


def test_the_writer_comes_back_though_the_queue_filled_without_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = Sink()
    lines = LogLines(2, sink)

    def none(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", none)
        assert [lines.put(logging.ERROR, str(n)) for n in range(4)] == [False] * 4
    assert lines.put(logging.ERROR, "no room yet") is False
    assert lines.drain(10)
    assert lines.put(logging.ERROR, "again") is True
    assert lines.drain(10)
    assert sink.lines[0] == "0" and sink.lines[-1] == "again"


class Leaves:
    """An object in a cycle: the collector finds it, at any line of whoever is running."""

    def __init__(self, said: Callable[[], object]) -> None:
        self.me, self.said = self, said

    def __del__(self) -> None:
        self.said()


@pytest.mark.parametrize("through", ["put", "stderr"])
def test_a_finalizer_that_writes_inside_a_write_does_not_stop_it(through: str) -> None:
    """L-m1: the collector may run in the middle of ``put``, and what it finalizes may write: the
    interpreter itself does, for a finalizer that fails. It is the same thread, so a lock that is
    not its own again would never be let go."""
    code = f"""
import gc, sys
from bladerunner.log_lines import LINES, installed
from tests.test_log_lines import Leaves
gc.set_threshold(1)
said = []
with installed(lambda level, line: said.append(line)):
    for n in range(3000):
        Leaves(lambda: LINES.put(40, "inside") if {through == "put"} else 1 / 0)
        LINES.put(40, "outside") if {through == "put"} else print("outside", file=sys.stderr)
        if n % 100 == 99:
            assert LINES.drain(10)
assert any("inside" in line or "ZeroDivisionError" in line for line in said)
assert said.count("outside") > 2000, said.count("outside")
"""
    done = subprocess.run(  # nosec B603 - this interpreter
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.returncode == 0, done.stderr


def test_stop_ends_the_writer_after_what_was_left_and_the_next_line_starts_another() -> None:
    """For a test that traces opcodes: Python 3.12 can crash with another thread alive."""
    sink = Sink()
    lines = LogLines(write=sink)
    assert lines.put(logging.WARNING, "before")
    writer = lines._writer
    assert writer is not None and lines.stop(10)
    assert not writer.is_alive() and sink.lines == ["before"]
    assert lines.stop(10)  # with no writer
    assert lines.put(logging.WARNING, "after") and lines.drain(10)
    assert sink.lines == ["before", "after"] and lines._writer is not writer


def test_a_stop_that_timed_out_does_not_end_the_writer_that_comes_after() -> None:
    sink = Sink(stuck=True)
    lines = LogLines(write=sink)
    assert lines.put(logging.WARNING, "a")
    assert not lines.stop(0.2) and not lines.stop(0.2)  # its writer is stuck: two marks are left
    sink.go.set()
    assert lines.drain(10) and lines.put(logging.WARNING, "b") and lines.drain(10)
    assert lines.put(logging.WARNING, "c") and lines.drain(10)
    assert sink.lines == ["a", "b", "c"]


def test_a_burst_is_kept_whole_and_what_waits_has_a_bound() -> None:
    """L-m2: 600 lines at once lost 343 with a log that worked."""
    sink = Sink(stuck=True)
    lines = LogLines(write=sink)
    assert all(lines.put(logging.WARNING, f"line {n} " + "x" * 300) for n in range(2000))
    kept = sum(lines.put(logging.WARNING, "x" * 10**6) for _ in range(2000))
    assert 0 < kept * log_lines.MAX_LINE <= 4 * 1024 * 1024  # characters, however long the lines
    assert lines.dropped == 2000 - kept
    sink.go.set()
    assert lines.drain(30)
    assert lines.put(logging.WARNING, "x" * 10**6)  # the room came back
    assert lines.drain(10)


def test_a_line_has_a_length() -> None:
    sink = Sink()
    lines = LogLines(write=sink)
    lines.put(logging.ERROR, "x" * 10**6)
    assert lines.drain(10)
    assert len(sink.lines[0]) < log_lines.MAX_LINE + 50 and "1000000" in sink.lines[0]


# --- the only way out of the process --------------------------------------------------------------


def _every_way_to_write(library: logging.Logger) -> None:
    logging.getLogger("bladerunner.hunt.session").warning("a module")
    logging.getLogger().error("the root")
    library.error("a library")
    logging.StreamHandler().emit(logging.makeLogRecord({"msg": "a new handler"}))
    print("a print", file=sys.stderr)
    # As Python does with both, and not as pytest, which takes them for itself.
    sys.stderr.write(warnings.formatwarning("a warning", UserWarning, "x.py", 1))
    dead = threading.Thread(name="dead")
    threading.__excepthook__(
        threading.ExceptHookArgs((IndexError, IndexError("a thread"), None, dead))
    )


WAYS = ("a module", "the root", "a library", "a new handler", "a print", "a warning", "a thread")


@pytest.fixture
def library() -> Iterator[logging.Logger]:
    """One that has a handler of its own and passes nothing on."""
    log = logging.getLogger("a_library")
    handler = logging.StreamHandler(io.StringIO())
    log.addHandler(handler)
    log.propagate = False
    yield log
    log.removeHandler(handler)
    log.propagate = True


def test_everything_that_the_process_writes_goes_through_the_queue(
    library: logging.Logger,
) -> None:
    sink, root, stderr = Sink(), list(logging.getLogger().handlers), sys.stderr
    own = list(library.handlers)
    with installed(sink):
        _every_way_to_write(library)
        assert LINES.drain(10)
        said = "\n".join(sink.lines)
        for way in WAYS:
            assert way in said, way
    assert (logging.getLogger().handlers, sys.stderr) == (root, stderr)  # as they were
    assert (library.handlers, library.propagate) == (own, False)
    assert own[0].stream.getvalue() == ""  # type: ignore[attr-defined]


def test_nobody_waits_for_a_log_that_does_not_answer(library: logging.Logger, stuck: Sink) -> None:
    def write() -> None:
        with installed(stuck):
            for _ in range(log_lines.MAX_WAITING):
                _every_way_to_write(library)
            done.set()

    done = threading.Event()
    before = LINES.dropped
    writing = threading.Thread(target=write, daemon=True)
    writing.start()
    assert done.wait(30)
    writing.join(log_lines.LAST_LINES_S + 10)
    assert not writing.is_alive() and stuck.lines == []
    assert LINES.dropped > before


def test_no_logger_of_the_engine_writes_by_itself() -> None:
    """In a process of its own, with everything that the engine imports: while it runs the only
    handler is the one of ``log_lines``."""
    code = """
import logging
from bladerunner.controller import processes
from bladerunner.engine import engine_process
from bladerunner.log_lines import _Handler
def look(settings):
    logs = [logging.getLogger(), *logging.Logger.manager.loggerDict.values()]
    found = {log.name: log.handlers for log in logs if getattr(log, "handlers", None)}
    assert list(found) == ["root"], found
    (ours,) = found["root"]
    assert type(ours) is _Handler
    assert all(getattr(log, "propagate", True) for log in logs)
    raise ValueError("looked")
processes.run = None
raise SystemExit(processes._main(["--config", "x"], "engine", lambda path: None, look))
"""
    done = subprocess.run(  # nosec B603 - this interpreter
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=False
    )
    assert done.stderr.strip() == "bladerunner: refusing to start: ValueError: looked"
    assert done.returncode == 2


# Processes of their own, which are not the deployment's: commands that a person runs, and what
# runs in the suspect's pod or speaks on its own standard output.
OTHERS = ("cli.py", "controller/ctl.py", "podsensor/", "podstopper/", "hunt/redaction_worker.py")
HANDLERS = {"addHandler", "basicConfig", "lastResort", "dictConfig", "fileConfig"}


def _direct(code: str) -> list[str]:
    """What in ``code`` would write to a stream, or make a logger do it."""
    found = []
    for node in ast.walk(ast.parse(code)):
        name = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")
        if name in HANDLERS or name.endswith("Handler") and "logging" in ast.unparse(node):
            found.append(f"{node.lineno}: {name}")
        elif name in ("__stderr__", "__stdout__") or ast.unparse(node) == "sys.stdout":
            found.append(f"{node.lineno}: {ast.unparse(node)}")
        elif isinstance(node, ast.Call) and ast.unparse(node).startswith(
            ("os.write(1", "os.write(2")
        ):
            found.append(f"{node.lineno}: os.write")
        elif isinstance(node, ast.Call) and ast.unparse(node.func) == "print":
            to = [ast.unparse(k.value) for k in node.keywords if k.arg == "file"]
            if to != ["sys.stderr"]:  # which ``log_lines`` replaces
                found.append(f"{node.lineno}: print")
    return found


@pytest.mark.parametrize(
    "code",
    [
        "logging.getLogger().addHandler(x)",
        "logging.basicConfig()",
        "h = logging.StreamHandler()",
        "sys.__stderr__.write('x')",
        "os.write(2, b'x')",
        "print('x')",
    ],
)
def test_the_check_finds_what_writes_directly(code: str) -> None:
    assert _direct(code)


def test_no_module_of_the_deployments_processes_writes_to_a_stream() -> None:
    looked = 0
    for path in sorted(SRC.rglob("*.py")):
        name = path.relative_to(SRC).as_posix()
        if name == "log_lines.py" or name.startswith(OTHERS):
            continue
        looked += 1
        assert _direct(path.read_text(encoding="utf-8")) == [], name
    assert looked > 90


# --- the end of the process -----------------------------------------------------------------------

ENDS = """
import logging, sys
from bladerunner.controller import processes
class Runtime:
    def start(self):
        for n in range(400):
            logging.getLogger("bladerunner.x").warning("%d %s", n, "x" * 2000)
            if n == 200:
                print("x" * 2000, file=sys.stderr)
    def stop(self):
        logging.getLogger("bladerunner.x").warning("stopped")
processes._wait_for_signal = lambda: None
raise SystemExit(processes._main(["--config", "x"], "engine", lambda path: None, lambda _: Runtime()))
"""


def test_a_process_whose_log_is_stuck_ends_all_the_same() -> None:
    """Nobody reads its standard error, and what it wrote does not fit in the pipe."""
    process = subprocess.Popen(  # nosec B603 - this interpreter
        [sys.executable, "-c", ENDS], stderr=subprocess.PIPE
    )
    try:
        began = time.monotonic()
        assert process.wait(60) == 0
        print(f"it ended in {time.monotonic() - began:.1f} s")
    finally:
        process.kill()
        process.communicate()


def test_a_thread_that_goes_on_writing_does_not_keep_a_process_whose_log_is_stuck() -> None:
    """b16 m-9: the log is not given back to the standard error, where that thread would take the
    lock of the stream that the interpreter flushes at its end."""
    code = ENDS.replace(
        "    def start(self):\n",
        """    def go_on(self):
        while True:
            logging.getLogger("bladerunner.y").warning("y" * 2000)
            print("y" * 2000, file=sys.stderr)
    def start(self):
        import threading
        threading.Thread(target=self.go_on, daemon=True).start()
""",
    )
    running = [
        subprocess.Popen(  # nosec B603 - this interpreter
            [sys.executable, "-c", code], stderr=subprocess.PIPE
        )
        for _ in range(4)
    ]
    try:
        assert [process.wait(30) for process in running] == [0] * 4
    finally:
        for process in running:
            process.kill()
            process.communicate()


def test_the_last_lines_of_a_process_are_written() -> None:
    code = ENDS.replace("range(400)", "range(3)")
    done = subprocess.run(  # nosec B603 - this interpreter
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.returncode == 0
    lines = done.stderr.splitlines()
    assert [line.split(" ")[0] for line in lines] == ["0", "1", "2", "stopped"]
