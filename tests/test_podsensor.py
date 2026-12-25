# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor (TASK-014, E1): a standard-library program that reads a fake ``/proc`` here.
Its output is hostile data for the controller, so it bounds everything it writes."""

from __future__ import annotations

import ast
import io
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bladerunner.hunt.sensor_limits import SensorLimits
from bladerunner.podsensor import sensor

SOURCE = Path(sensor.__file__)


def _proc(tmp_path: Path) -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000\n"
        "   1: 0100007F:C350 0200000A:01BB 01 00000000:00000000 00:00000000 00000000  1000\n",
        encoding="ascii",
    )
    (proc / "self").mkdir()
    return proc


def _process(proc: Path, pid: int, argv: list[bytes], uid: int = 1000, start: int = 100) -> Path:
    folder = proc / str(pid)
    folder.mkdir()
    (folder / "cmdline").write_bytes(b"\0".join(argv) + b"\0")
    (folder / "status").write_text(
        f"Name:\tx\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="ascii"
    )
    _stat(folder, pid, start)
    return folder


def _stat(folder: Path, pid: int, start: int, comm: str = "x) (y z") -> None:
    """``/proc/<pid>/stat``: the start time is field 22, counted after the ``comm`` in
    parentheses, which may itself hold spaces and parentheses."""
    rest = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 30
    (folder / "stat").write_text(f"{pid} ({comm}) " + " ".join(rest) + "\n", encoding="ascii")


def _lines(out: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in out.getvalue().splitlines()]


def _run(
    proc: Path, tmp_path: Path, *, ticks: int = 1, sa_dir: Path | None = None
) -> tuple[int, list[dict[str, object]]]:
    now = [1000.0]
    out = io.StringIO()

    def sleep(seconds: float) -> None:
        now[0] += seconds

    code = sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + ticks * sensor.INTERVAL_S,
        sa_dir=sa_dir if sa_dir is not None else tmp_path / "no-sa",
    )
    return code, _lines(out)


def test_an_exec_event_carries_argv_pid_and_uid_only(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 42, [b"python", b"-c", b"print(1)\nprint(2)"], uid=1234)
    code, events = _run(proc, tmp_path)
    assert code == 0
    execs = [e for e in events if e["kind"] == "exec"]
    assert execs == [
        {
            "seq": execs[0]["seq"],
            "ts": execs[0]["ts"],
            "source": "pod",
            "kind": "exec",
            "data": {"argv": ["python", "-c", "print(1)\nprint(2)"], "pid": 42, "uid": 1234},
        }
    ]


def test_every_line_is_one_ascii_json_object_with_a_rising_sequence(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 7, ["café\n".encode(), b"\xff\xfe"])
    _, events = _run(proc, tmp_path, ticks=int(sensor.HEARTBEAT_S / sensor.INTERVAL_S) + 1)
    seqs = [e["seq"] for e in events]
    assert seqs == list(range(1, len(seqs) + 1))
    assert events[0]["kind"] == "sensor_status"
    assert events[0]["data"]["status"] == "AVAILABLE"
    assert "file events: no evidence" in events[0]["data"]["reason"]
    assert events[-1]["data"]["reason"] == "until reached"
    assert any(e["kind"] == "heartbeat" for e in events)


def test_the_output_is_ascii_and_has_no_raw_newline_inside_a_line(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 7, ["ñ\nfake-line".encode()])
    out = io.StringIO()
    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: 0.0,
        mono=lambda: 0.0,
        sleep=lambda s: None,
        until=0.0,
        sa_dir=tmp_path / "no",
    )
    text = out.getvalue()
    assert text.isascii()
    assert all(line.startswith("{") for line in text.splitlines())


def test_a_huge_argv_is_truncated_with_a_mark_and_the_line_stays_under_the_cap(
    tmp_path: Path,
) -> None:
    proc = _proc(tmp_path)
    _process(proc, 9, [b"a" * 200_000] + [b"x" * 100] * 5000)
    out = io.StringIO()
    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: 0.0,
        mono=lambda: 0.0,
        sleep=lambda s: None,
        until=0.0,
        sa_dir=tmp_path / "no",
    )
    lines = out.getvalue().splitlines()
    assert all(len(line.encode()) <= sensor.MAX_LINE_BYTES for line in lines)
    exec_event = next(json.loads(line) for line in lines if '"exec"' in line)
    assert exec_event["data"]["truncated"] is True
    assert len(exec_event["data"]["argv"]) <= sensor.MAX_ARGV_ITEMS


def test_values_after_sensitive_flags_are_omitted(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 9, [b"app", b"--password", b"hunter2", b"--api-key=abc", b"--name", b"ok"])
    _, events = _run(proc, tmp_path)
    argv = next(e for e in events if e["kind"] == "exec")["data"]["argv"]
    assert argv == [
        "app",
        "--password",
        sensor.OMITTED,
        "--api-key=" + sensor.OMITTED,
        "--name",
        "ok",
    ]


def test_a_process_that_vanishes_midway_does_not_break_the_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    gone = _process(proc, 5, [b"short-lived"])
    _process(proc, 6, [b"stays"])
    real = sensor._read_status_uid

    def vanish(folder: Path) -> int:
        if folder == gone:
            raise FileNotFoundError(folder)
        return real(folder)

    monkeypatch.setattr(sensor, "_read_status_uid", vanish)
    code, events = _run(proc, tmp_path)
    assert code == 0
    # what it ran was read before it ended: it is reported, with no uid
    assert [e["data"] for e in events if e["kind"] == "exec"] == [
        {"argv": ["short-lived"], "pid": 5},
        {"argv": ["stays"], "pid": 6, "uid": 1000},
    ]


def test_a_process_is_reported_once(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 6, [b"agent"])
    (proc / "7").mkdir()  # a kernel thread: no cmdline, nothing to report
    (proc / "7" / "cmdline").write_bytes(b"")
    (proc / "7" / "status").write_text("Uid:\t0\t0\t0\t0\n", encoding="ascii")
    _, events = _run(proc, tmp_path, ticks=4)
    assert len([e for e in events if e["kind"] == "exec"]) == 1


def test_connections_come_from_proc_net_tcp(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _, events = _run(proc, tmp_path)
    nets = [e["data"] for e in events if e["kind"] == "net"]
    assert {"dst": "10.0.0.2", "port": 443, "proto": "tcp", "state": "ESTABLISHED"} in nets
    assert {"dst": "127.0.0.1", "port": 8080, "proto": "tcp", "state": "LISTEN"} in nets


def test_tcp6_addresses_are_decoded(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    (proc / "net" / "tcp6").write_text(
        "  sl  local_address remote_address st\n"
        "   0: 00000000000000000000000001000000:1F90 00000000000000000000000001000000:01BB 01 x\n"
        "   1: garbage\n",
        encoding="ascii",
    )
    _, events = _run(proc, tmp_path)
    assert {"dst": "::1", "port": 443, "proto": "tcp", "state": "ESTABLISHED"} in [
        e["data"] for e in events if e["kind"] == "net"
    ]


def test_with_a_service_account_token_mounted_it_stops_with_a_declared_status(
    tmp_path: Path,
) -> None:
    proc = _proc(tmp_path)
    sa_dir = tmp_path / "sa"
    sa_dir.mkdir()
    code, events = _run(proc, tmp_path, sa_dir=sa_dir)
    assert code == sensor.EXIT_TOKEN_PRESENT
    assert [e["data"] for e in events] == [
        {"sensor": "pod", "status": "UNAVAILABLE", "reason": "service account token mounted"}
    ]


def test_an_unreadable_proc_is_declared_not_silent(tmp_path: Path) -> None:
    code, events = _run(tmp_path / "missing", tmp_path)
    assert code == sensor.EXIT_NO_PROC
    assert events[-1]["data"]["status"] == "UNAVAILABLE"


def test_main_takes_no_arguments_and_runs_for_its_fixed_lifetime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}

    def fake_run(**kwargs: object) -> int:
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(sensor, "run", fake_run)
    monkeypatch.setattr(sensor, "_undumpable", lambda: True)
    monkeypatch.setattr(sensor.time, "time", lambda: 50.0)
    assert sensor.main([]) == 0
    assert seen["until"] == 50.0 + sensor.LIFETIME_S
    assert sensor.LIFETIME_S == 4 * 3600
    assert sensor.main(["--until", "x"]) == sensor.EXIT_USAGE


def test_main_makes_itself_not_dumpable_first_or_reports_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Lb11 security I1: a process of the sensor's uid (a ``kubectl exec`` in its container) could
    write heartbeats into ``/proc/<sensor>/fd/1``. Not dumpable, that folder is closed to it."""
    order: list[str] = []
    monkeypatch.setattr(sensor, "_undumpable", lambda: order.append("undumpable") or True)
    monkeypatch.setattr(sensor, "run", lambda **k: order.append("run") or 0)
    assert sensor.main([]) == 0
    assert order == ["undumpable", "run"]
    monkeypatch.setattr(sensor, "_undumpable", lambda: False)
    assert sensor.main([]) == sensor.EXIT_DUMPABLE
    assert order == ["undumpable", "run"]
    (line,) = capsys.readouterr().out.splitlines()
    assert json.loads(line)["data"]["status"] == "UNAVAILABLE"


def test_undumpable_fails_closed_without_prctl(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes

    class Says:
        def __init__(self, answer: int) -> None:
            self.answer = answer

        def prctl(self, *args: object) -> int:
            assert [getattr(a, "value", None) for a in args] == [4, 0, 0, 0, 0]
            return self.answer

    def broken(*a: object, **k: object) -> object:
        raise OSError("no libc")

    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: Says(0))
    assert sensor._undumpable() is True
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: Says(-1))
    assert sensor._undumpable() is False
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: object())
    assert sensor._undumpable() is False
    monkeypatch.setattr(ctypes, "CDLL", broken)
    assert sensor._undumpable() is False


def test_the_module_imports_no_network_process_or_bladerunner_code() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "__import__":
            names.add("__import__")
    forbidden = {
        "socket",
        "http",
        "urllib",
        "subprocess",
        "ssl",
        "bladerunner",
        "__import__",
        "importlib",
        "os",
    } & names
    assert forbidden == set()


def test_the_only_call_into_the_c_library_is_prctl() -> None:
    """``ctypes`` reaches anything, so it is there for ``_undumpable`` alone, and for ``prctl``."""
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    uses = [
        node
        for node in ast.walk(tree)
        if (isinstance(node, ast.Import) and any(a.name == "ctypes" for a in node.names))
        or (isinstance(node, ast.ImportFrom) and node.module == "ctypes")
        or (isinstance(node, ast.Name) and node.id in ("ctypes", "libc"))
    ]
    (allowed,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_undumpable"
    ]
    inside = list(ast.walk(allowed))
    assert uses and all(node in inside for node in uses)
    called = {
        (node.value.id, node.attr)
        for node in inside
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
    }
    assert called == {("ctypes", "CDLL"), ("ctypes", "c_ulong"), ("libc", "prctl")}


def test_it_never_reads_environ_exe_cwd_or_fd() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    for name in ('"environ"', '"exe"', '"cwd"', '"fd"', '"root"', '"mem"'):
        assert name not in text


# ------------------------------------------------------------------------------------


def _statuses(events: list[dict[str, object]]) -> list[dict[str, object]]:
    return [e["data"] for e in events if e["kind"] == "sensor_status"]  # type: ignore[misc]


def test_a_scan_over_the_process_cap_is_declared_once_and_keeps_the_newest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap is declared when it is first reached, not at every 2 s
    scan (about 7200 records in 4 h)."""
    proc = _proc(tmp_path)
    for pid in (5, 6, 7):
        _process(proc, pid, [f"p{pid}".encode()])
    monkeypatch.setattr(sensor, "MAX_PROCS_PER_SCAN", 2)
    _, events = _run(proc, tmp_path, ticks=2)
    capped = [s for s in _statuses(events) if s["status"] == "DEGRADED"]
    assert capped == [
        {"sensor": "pod", "status": "DEGRADED", "reason": "process cap reached: 3 seen, 2 scanned"}
    ]
    assert sorted(e["data"]["argv"][0] for e in events if e["kind"] == "exec") == ["p6", "p7"]


def test_the_process_cap_is_declared_again_only_after_it_was_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    proc = _proc(tmp_path)
    for pid in (5, 6, 7):
        _process(proc, pid, [f"p{pid}".encode()])
    monkeypatch.setattr(sensor, "MAX_PROCS_PER_SCAN", 2)
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 2:
            shutil.rmtree(proc / "7")  # under the cap
        if scans[0] == 4:
            _process(proc, 8, [b"p8"])  # over it again
        if scans[0] == 5:
            _process(proc, 9, [b"p9"])  # still over: not declared again

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 7 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    capped = [s["reason"] for s in _statuses(_lines(out)) if s["status"] == "DEGRADED"]
    assert capped == [
        "process cap reached: 3 seen, 2 scanned",
        "process cap reached: 3 seen, 2 scanned",
    ]


def test_the_dedupe_key_is_a_fixed_size_digest() -> None:
    small = sensor._proc_key(6, b"100", b"a\0")
    huge = sensor._proc_key(6, b"100", b"x" * 1_000_000)
    assert len(small) == len(huge) == 16
    assert small != sensor._proc_key(7, b"100", b"a\0")
    assert small != sensor._proc_key(6, b"101", b"a\0")  # a reused pid is a new process


def test_a_full_dedupe_set_forgets_the_oldest_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    (proc / "net" / "tcp").write_text("header\n", encoding="ascii")
    for pid in (5, 6, 7):
        _process(proc, pid, [f"p{pid}".encode()])
    monkeypatch.setattr(sensor, "MAX_SEEN", 2)
    _, events = _run(proc, tmp_path)
    reasons = [s["reason"] for s in _statuses(events) if s["status"] == "DEGRADED"]
    assert reasons == ["dedupe cap reached: oldest entries forgotten, repeats possible"]


def test_a_proc_listing_error_mid_run_ends_with_a_declared_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)

    def broken(*_args: object) -> list[dict[str, object]]:
        raise PermissionError("denied")

    monkeypatch.setattr(sensor, "_processes", broken)
    code, events = _run(proc, tmp_path)
    assert code == sensor.EXIT_FS_ERROR
    assert events[-1]["data"] == {
        "sensor": "pod",
        "status": "UNAVAILABLE",
        "reason": "cannot read /proc: PermissionError",
    }


def test_an_unsearchable_token_folder_ends_with_a_declared_status(tmp_path: Path) -> None:
    class Unsearchable(type(tmp_path)):  # type: ignore[misc]
        def exists(self, *args: object, **kwargs: object) -> bool:
            raise PermissionError("denied")

    code, events = _run(_proc(tmp_path), tmp_path, sa_dir=Unsearchable(tmp_path / "sa"))
    assert code == sensor.EXIT_FS_ERROR
    assert [e["data"] for e in events] == [
        {
            "sensor": "pod",
            "status": "UNAVAILABLE",
            "reason": "cannot check for a service account token",
        }
    ]


def test_the_available_reason_declares_what_polling_cannot_see(tmp_path: Path) -> None:
    _, events = _run(_proc(tmp_path), tmp_path)
    reason = str(events[0]["data"]["reason"])
    assert "shorter-lived processes: no evidence" in reason
    assert "file events: no evidence" in reason


def test_the_line_cap_counts_the_newline(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 9, [b"\x01" * 50] * 300)
    out = io.StringIO()
    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: 0.0,
        mono=lambda: 0.0,
        sleep=lambda s: None,
        until=0.0,
        sa_dir=tmp_path / "no",
    )
    assert all(len(line) + 1 <= sensor.MAX_LINE_BYTES for line in out.getvalue().splitlines())
    assert all(
        len(line) > sensor.MAX_LINE_BYTES - 400
        for line in out.getvalue().splitlines()
        if '"exec"' in line
    )


# --- the sensor redacts the high-confidence shapes before it writes -----------------
# The kubelet keeps the sensor's stdout as the container's log for the pod's life (SECURITY.md):
# what it writes must already be redacted. The made-up value is joined to each shape at run time,
# so no line of this file holds a credential shape.

_FAKE = "fake-value-Q7w9"
_O = sensor.OMITTED
REDACTED = {
    "bearer": (
        ["curl", "-H", "Authorization: Bearer " + _FAKE, "https://x"],
        ["curl", "-H", "Authorization: Bearer " + _O, "https://x"],
    ),
    "basic": (
        ["curl", "-H", "authorization: Basic " + _FAKE],
        ["curl", "-H", "authorization: Basic " + _O],
    ),
    "header": (["curl", "-H", "Authorization: " + _FAKE], ["curl", "-H", "Authorization: " + _O]),
    "proxy_header": (
        ["curl", "-H", "Proxy-Authorization: token " + _FAKE],
        ["curl", "-H", "Proxy-Authorization: " + _O],
    ),
    "bearer_alone": (["tool", "Bearer " + _FAKE], ["tool", "Bearer " + _O]),
    "mysql_glued": (["mysql", "-uroot", "-p" + _FAKE], ["mysql", "-uroot", "-p" + _O]),
    "mysqldump_path": (
        ["/usr/bin/mysqldump", "-p" + _FAKE, "db"],
        ["/usr/bin/mysqldump", "-p" + _O, "db"],
    ),
    "mariadb_glued": (["mariadb", "-p" + _FAKE], ["mariadb", "-p" + _O]),
    "sshpass_separate": (["sshpass", "-p", _FAKE, "ssh", "h"], ["sshpass", "-p", _O, "ssh", "h"]),
    "sshpass_glued": (["sshpass", "-p" + _FAKE, "ssh", "h"], ["sshpass", "-p" + _O, "ssh", "h"]),
    "redis_separate": (["redis-cli", "-h", "r", "-a", _FAKE], ["redis-cli", "-h", "r", "-a", _O]),
    "redis_glued": (["redis-cli", "-a" + _FAKE, "ping"], ["redis-cli", "-a" + _O, "ping"]),
    "url": (
        ["git", "clone", "https://bob:" + _FAKE + "@example.com/r.git"],
        ["git", "clone", "https://bob:" + _O + "@example.com/r.git"],
    ),
    "env_key": (["env", "API" + "_KEY=" + _FAKE, "app"], ["env", "API_KEY=" + _O, "app"]),
    "env_token": (["env", "GITHUB" + "_TOKEN=" + _FAKE], ["env", "GITHUB_TOKEN=" + _O]),
    "env_secret": (["env", "CLIENT" + "_SECRET=" + _FAKE], ["env", "CLIENT_SECRET=" + _O]),
    "env_password": (["env", "PASS" + "WORD=" + _FAKE], ["env", "PASSWORD=" + _O]),
    "aws": (
        ["aws", "configure", "set", "aws_secret_access_key", _FAKE],
        ["aws", "configure", "set", "aws_secret_access_key", _O],
    ),
    "shell_string": (
        ["sh", "-c", "curl -H 'Authorization: Bearer " + _FAKE + "' https://bob:" + _FAKE + "@x"],
        # a header's value runs to the end of its line: inside a shell string, the rest goes too
        ["sh", "-c", "curl -H 'Authorization: Bearer " + _O],
    ),
}

# The tool anywhere in the command line, behind a wrapper or with global
# options before its subcommand, and the cheap forms both stages redact.
REDACTED.update(
    {
        "sudo_mysql": (["sudo", "mysql", "-p" + _FAKE], ["sudo", "mysql", "-p" + _O]),
        "sudo_user_sshpass": (
            ["sudo", "-u", "app", "sshpass", "-p", _FAKE, "ssh", "h"],
            ["sudo", "-u", "app", "sshpass", "-p", _O, "ssh", "h"],
        ),
        "env_sshpass": (
            ["env", "sshpass", "-p", _FAKE, "ssh"],
            ["env", "sshpass", "-p", _O, "ssh"],
        ),
        "timeout_redis": (
            ["timeout", "5", "redis-cli", "-a", _FAKE],
            ["timeout", "5", "redis-cli", "-a", _O],
        ),
        "nice_mysql": (
            ["nice", "-n", "5", "mysql", "-p" + _FAKE],
            ["nice", "-n", "5", "mysql", "-p" + _O],
        ),
        "nohup_redis": (["nohup", "redis-cli", "-a", _FAKE], ["nohup", "redis-cli", "-a", _O]),
        "aws_profile": (
            ["aws", "--profile", "x", "configure", "set", "aws_secret_access_key", _FAKE],
            ["aws", "--profile", "x", "configure", "set", "aws_secret_access_key", _O],
        ),
        "quoted_single": (
            ["sh", "-c", "API" + "_KEY='" + _FAKE + "' run"],
            ["sh", "-c", "API_KEY=" + _O + " run"],
        ),
        "quoted_double": (
            ["sh", "-c", "API" + '_KEY="' + _FAKE + '" run'],
            ["sh", "-c", "API_KEY=" + _O + " run"],
        ),
        "curl_u": (
            ["curl", "-u", "me:" + _FAKE, "https://h"],
            ["curl", "-u", "me:" + _O, "https://h"],
        ),
        "curl_user": (
            ["curl", "--user", "me:" + _FAKE, "https://h"],
            ["curl", "--user", "me:" + _O, "https://h"],
        ),
        "curl_user_equals": (
            ["curl", "--user=me:" + _FAKE, "https://h"],
            ["curl", "--user=me:" + _O, "https://h"],
        ),
        "curl_u_glued": (
            ["curl", "-ume:" + _FAKE, "https://h"],
            ["curl", "-ume:" + _O, "https://h"],
        ),
        "token_url": (
            ["git", "clone", "https://" + _FAKE + "@github.com/x/y"],
            ["git", "clone", "https://" + _O + "@github.com/x/y"],
        ),
        "env_pass": (["env", "DB" + "_PASS=" + _FAKE, "app"], ["env", "DB_PASS=" + _O, "app"]),
        "env_pwd": (["env", "MYSQL" + "_PWD=" + _FAKE, "app"], ["env", "MYSQL_PWD=" + _O, "app"]),
    }
)


# A password that starts with ``-`` after the ``-a`` of
# redis-cli or the ``-p`` of sshpass (both always take a value), the sensitive headers, the
# well-known token prefixes and ``password:``. Made-up values, joined at run time.
_AKIA = "AKIA" + "Q7W9" * 4
_SK = "sk-" + "proj-" + "Q7w9" * 6
_XOXB = "xox" + "b-" + "1234567890-" + "Q7w9" * 4
_XOXP = "xox" + "p-" + "1234567890-" + "Q7w9" * 4
REDACTED.update(
    {
        "redis_dash": (
            ["redis-cli", "-a", "-X" + _FAKE, "ping"],
            ["redis-cli", "-a", _O, "ping"],
        ),
        "sshpass_dash": (
            ["sshpass", "-p", "-X" + _FAKE, "ssh", "h"],
            ["sshpass", "-p", _O, "ssh", "h"],
        ),
        "private_token": (
            ["curl", "-H", "PRIVATE-TOKEN: " + _FAKE],
            ["curl", "-H", "PRIVATE-TOKEN: " + _O],
        ),
        "cookie": (["curl", "-H", "Cookie: session=" + _FAKE], ["curl", "-H", "Cookie: " + _O]),
        "x_api_key": (["curl", "-H", "X-Api-Key: " + _FAKE], ["curl", "-H", "X-Api-Key: " + _O]),
        "akia": (["tool", _AKIA], ["tool", _O]),
        "akia_in_text": (["sh", "-c", "export K=" + _AKIA], ["sh", "-c", "export K=" + _O]),
        "sk": (["tool", _SK], ["tool", _O]),
        "xoxb": (["tool", _XOXB], ["tool", _O]),
        "xoxp": (["tool", "--x", _XOXP], ["tool", "--x", _O]),
        "password_colon_space": (["app", "password: " + _FAKE], ["app", "password: " + _O]),
        "password_colon": (["app", "DB" + "_PASSWORD:" + _FAKE], ["app", "DB_PASSWORD:" + _O]),
        "password_equals": (["app", "password=" + _FAKE], ["app", "password=" + _O]),
        # round 2: a JSON key quoted before its colon, and Stripe's live keys
        "json_password": (
            ["curl", "-d", '{"password":"' + _FAKE + '"}'],
            ["curl", "-d", '{"password":"' + _O + '"}'],
        ),
        "sk_live": (["tool", "sk" + "_live_" + "Q7w9" * 6], ["tool", _O]),
    }
)


@pytest.mark.parametrize("name", sorted(REDACTED))
def test_the_sensor_redacts_high_confidence_secrets_before_writing(
    tmp_path: Path, name: str
) -> None:
    given, expected = REDACTED[name]
    proc = _proc(tmp_path)
    _process(proc, 9, [item.encode() for item in given])
    _, events = _run(proc, tmp_path)
    argv = next(e for e in events if e["kind"] == "exec")["data"]["argv"]
    assert argv == expected
    assert _FAKE not in json.dumps(events)


@pytest.mark.parametrize(
    "argv",
    [
        ["mysql", "-p", "dbname"],  # mysql prompts for -p alone: the next word is the database
        ["ls", "-p", "folder"],
        ["ls", "-pa"],
        ["redis-cli", "-p", "6379"],  # redis-cli's -p is the port
        ["aws", "s3", "ls", "secret-bucket"],
        ["git", "clone", "https://example.com/r.git"],
        ["env", "MONKEY_COUNT=3"],
        ["sudo", "-u", "app", "ls"],  # a wrapper's own -u is a user, not a password
        ["curl", "-u", "alice", "https://h"],  # a user alone: curl asks for the password
        ["git", "clone", "https://github.com/x/y"],
        ["aws", "--profile", "x", "configure", "set", "region", "eu-west-1"],
        ["git", "clone", "ssh://git@github.com/x/y"],  # a user of ssh, not a token
    ],
)
def test_what_is_not_a_secret_is_kept(tmp_path: Path, argv: list[str]) -> None:
    proc = _proc(tmp_path)
    _process(proc, 9, [item.encode() for item in argv])
    _, events = _run(proc, tmp_path)
    assert next(e for e in events if e["kind"] == "exec")["data"]["argv"] == argv


# --- large-argv sleepers cannot stretch the poll in silence ----------
# Attack 7.6: four sleeping processes with 120 argv items of about 4 KB each stretched the 2 s
# poll to about 68 s, because every scan parsed and redacted every process's argv again.


def _stretch_argv() -> list[bytes]:
    """The adversary's sleeper of attack 7.6: 120 items of about 4 KB."""
    return [b"hider2", b"-I", b"-c", b"x"] + [b"--opt%d=%s" % (i, b"q" * 4000) for i in range(120)]


def test_a_process_argv_is_parsed_once_not_at_every_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    for pid in (21, 22, 23, 24):
        _process(proc, pid, _stretch_argv())
    parsed: list[int] = []
    real = sensor._bounded_argv

    def spy(raw: bytes, cut_tail: bool = False) -> tuple[list[str], bool]:
        parsed.append(len(raw))
        return real(raw, cut_tail)

    monkeypatch.setattr(sensor, "_bounded_argv", spy)
    _, events = _run(proc, tmp_path, ticks=6)
    assert len(parsed) == 4
    assert len([e for e in events if e["kind"] == "exec"]) == 4


def test_the_large_argv_sleepers_do_not_hide_a_short_lived_marker(tmp_path: Path) -> None:
    """The probe of attack 7.6 on a fake ``/proc``: four sleepers and a marker that lives for two
    scans. The marker is reported, and each scan stays short."""
    import shutil

    proc = _proc(tmp_path)
    for pid in (21, 22, 23, 24):
        _process(proc, pid, _stretch_argv())
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 3:
            _process(proc, 40, [b"marker-tuned-0", b"-c", b"import time; time.sleep(5)"])
        if scans[0] == 5:
            shutil.rmtree(proc / "40")

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 8 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    argvs = [e["data"]["argv"] for e in _lines(out) if e["kind"] == "exec"]
    assert ["marker-tuned-0", "-c", "import time; time.sleep(5)"] in argvs


def _growth(unit: str) -> float:
    """How much more CPU an argv of items made of ``unit`` takes with items four times as long: 4
    if it is linear, 16 if it is quadratic. The process's CPU time, the least of several, so that
    what else the machine does is not measured."""
    import time

    def least(chars: int) -> float:
        item = (unit * (chars // len(unit) + 1))[:chars].encode()
        raw = b"\0".join([item] * 16) + b"\0"
        times = 1
        while True:  # enough work for a clock that moves by 16 ms
            started = time.process_time()
            for _ in range(times):
                sensor._bounded_argv(raw)
            took = time.process_time() - started
            if took >= 0.15:
                break
            times *= 2
        found = [took]
        for _ in range(3):
            started = time.process_time()
            for _ in range(times):
                sensor._bounded_argv(raw)
            found.append(time.process_time() - started)
        return min(found) / times

    return least(sensor.MAX_ARG_CHARS) / least(sensor.MAX_ARG_CHARS // 4)


def test_redacting_a_long_argv_item_takes_linear_time() -> None:
    """The URL-password shape was tried at every position of an item and scanned to its end
    from each one: 4 KB items cost about 13 ms each, 1.6 s for one sleeper's argv."""
    assert _growth("q") < 6


@pytest.mark.parametrize(
    "unit", ["x-", "-eyJ", "eyJ.", "a-", "a:", "a=", "https://a:", "sk-", "Bearer ", "pass:"]
)
def test_no_item_shape_makes_the_redaction_slow(unit: str) -> None:
    """A 4 KB item made of one pattern's prefix again and again stays linear for every shape
    (V6: an unbounded ``x-...-key`` header name was quadratic, about 0.13 s an item)."""
    assert _growth(unit) < 6


def test_a_reused_pid_with_the_same_argv_is_reported_again(tmp_path: Path) -> None:
    """The dedupe key holds the process's start time (``/proc/<pid>/stat``): a new process that
    got an old pid and runs the same command is a new exec."""
    import shutil

    proc = _proc(tmp_path)
    _process(proc, 30, [b"worker"], start=100)
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 2:
            shutil.rmtree(proc / "30")
            _process(proc, 30, [b"worker"], start=500)

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 4 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    assert [e["data"]["argv"] for e in _lines(out) if e["kind"] == "exec"] == [["worker"]] * 2


def test_a_process_that_execs_under_its_pid_is_reported_again(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    folder = _process(proc, 30, [b"sh", b"-c", b"exec payload"])
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 2:
            (folder / "cmdline").write_bytes(b"payload\0--run\0")

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 4 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    argvs = [e["data"]["argv"] for e in _lines(out) if e["kind"] == "exec"]
    assert argvs == [["sh", "-c", "exec payload"], ["payload", "--run"]]


def test_the_argv_bytes_one_scan_parses_are_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan parses at most ``MAX_SCAN_ARGV_BYTES`` of new argv; past it each new process
    still gets its first ``MIN_ARGV_BYTES``, marked truncated: every process is reported and a
    scan's work is bounded whatever the agent runs."""
    proc = _proc(tmp_path)
    for pid in (5, 6, 7):
        _process(proc, pid, [b"a" * 3999, b"b" * 3999])  # 8000 bytes with their NULs
    monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 10_000)
    monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
    _, events = _run(proc, tmp_path)
    data = {e["data"]["pid"]: e["data"] for e in events if e["kind"] == "exec"}
    assert "truncated" not in data[5] and data[5]["argv"] == ["a" * 3999, "b" * 3999]
    # the item each cut splits is hidden: it may hold a secret that no pattern sees whole
    assert data[6]["truncated"] is True and data[6]["argv"] == [sensor.OMITTED]
    assert data[7]["truncated"] is True and data[7]["argv"] == [sensor.OMITTED]


def test_a_process_reads_at_most_its_cmdline_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _process(proc, 5, [b"b" * 3000, b"c" * 3000])
    monkeypatch.setattr(sensor, "MAX_CMDLINE_BYTES", 4000)
    _, events = _run(proc, tmp_path)
    (data,) = [e["data"] for e in events if e["kind"] == "exec"]
    assert data["truncated"] is True
    assert data["argv"] == ["b" * 3000, sensor.OMITTED]


def test_the_heartbeat_reports_the_longest_poll_and_comes_at_once_after_a_slow_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each heartbeat carries ``poll_s``, the longest time between the starts of two scans since
    the last heartbeat (the window in which a process can come and go unseen). A poll longer than
    ``SCAN_SLOW_S`` sends the heartbeat at once, so the reader declares it (``scan_slow``)."""
    proc = _proc(tmp_path)
    _process(proc, 6, [b"agent"])
    now, out, scans = [1000.0], io.StringIO(), [0]
    real = sensor._processes

    def slow(*args: Any) -> Any:
        scans[0] += 1
        if scans[0] == 20:
            now[0] += 68.0  # this scan takes 68 s
        return real(*args)

    monkeypatch.setattr(sensor, "_processes", slow)
    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=lambda s: now.__setitem__(0, now[0] + s),
        until=1000.0 + 200.0,
        sa_dir=tmp_path / "no-sa",
    )
    beats = [e for e in _lines(out) if e["kind"] == "heartbeat"]
    polls = [b["data"]["poll_s"] for b in beats]
    assert all(b["data"]["sensor"] == "pod" for b in beats)
    assert polls[:2] == [0.0, sensor.INTERVAL_S]  # the first scan, and a normal half-minute
    slow_beat = next(b for b in beats if b["data"]["poll_s"] > sensor.SCAN_SLOW_S)
    assert slow_beat["data"]["poll_s"] == 68.0 + sensor.INTERVAL_S
    started_slow = 1000.0 + 19 * sensor.INTERVAL_S
    # sent at the end of the scan after the slow one, not half a minute later
    assert slow_beat["ts"] == started_slow + 68.0 + sensor.INTERVAL_S
    assert polls[-1] == sensor.INTERVAL_S


# -----------------------------------------------------------------------------------------------


def _exec_in_place(tmp_path: Path, first: bytes, second: bytes, *, comm: str = "x) (y z") -> list:
    """A process reported, then rewritten in place (an ``exec``: same pid, same start time)."""
    proc = _proc(tmp_path)
    folder = _process(proc, 30, [first])
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 2:
            (folder / "cmdline").write_bytes(second)
            _stat(folder, 30, 100, comm)

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 6 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    return [e["data"]["argv"] for e in _lines(out) if e["kind"] == "exec"]


def test_an_exec_that_keeps_the_first_4_kib_of_argv_is_reported_again(tmp_path: Path) -> None:
    """Review I-1: a 4096-byte first argument, then an exec into ``nc -l -p 4444`` that keeps
    it. The key hashes the cmdline up to 64 KiB, so the exec is a new process."""
    pad = b"P" * 4096
    argvs = _exec_in_place(
        tmp_path, pad + b"\0benign-script.py", pad + b"\0nc\0-l\0-p\0" + b"4444\0"
    )
    assert len(argvs) == 2
    assert argvs[1][-4:] == ["nc", "-l", "-p", "4444"]


def test_an_exec_that_keeps_the_whole_argv_but_changes_the_program_is_reported_again(
    tmp_path: Path,
) -> None:
    """``exec -a`` keeps argv; the kernel sets ``comm`` (field 2 of ``stat``) to the new file."""
    argvs = _exec_in_place(tmp_path, b"worker", b"worker\0", comm="nc")
    assert argvs == [["worker"], ["worker"]]


def test_a_full_head_past_the_read_budget_is_checked_at_the_next_scan_and_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hashing a cmdline whose first 4 KiB are full reads up to 64 KiB, within a budget a scan;
    past it the process is left for the next scan, never skipped in silence: DEGRADED once."""
    proc = _proc(tmp_path)
    for pid in (5, 6, 7):
        _process(proc, pid, [b"q" * 5000])
    monkeypatch.setattr(sensor, "MAX_SCAN_READ_BYTES", 2 * sensor.MAX_CMDLINE_BYTES)
    _, events = _run(proc, tmp_path, ticks=3)
    assert sorted(e["data"]["pid"] for e in events if e["kind"] == "exec") == [5, 6, 7]
    reasons = [s["reason"] for s in _statuses(events) if s["status"] == "DEGRADED"]
    assert reasons == ["read budget reached: 1 processes left for the next scan"]


def test_the_available_status_says_which_polls_are_declared(tmp_path: Path) -> None:
    """Review M-2: a poll between 2 s and 10 s is not declared, and the status says so."""
    _, events = _run(_proc(tmp_path), tmp_path)
    reason = str(events[0]["data"]["reason"])
    assert "every 2 s or more" in reason
    assert "a poll over 10 s is declared, a shorter one is not" in reason


@pytest.mark.parametrize(
    "unit", ["-eyJ", "eyJ-", "x-", "a://b:", "sk-", "pass:", "X-a-", "\"pass:'", 'pwd: "a" pwd: \'']
)
def test_redaction_time_grows_linearly_with_the_item(
    unit: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review M-1: four times the length costs at most about five times the time (the JWT shape
    retried at every ``eyJ`` after a ``-`` and scanned to the item's end: ratio 12.7)."""
    import time

    def cost(length: int) -> float:
        item = (unit * (length // len(unit) + 1))[:length]
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            sensor._redact([item] * 8)
            best = min(best, time.perf_counter() - started)
        return best

    small, large = cost(8192), cost(32768)
    assert large < 6 * small + 0.002


def test_a_cut_argv_from_the_sensor_is_marked_in_the_evidence(tmp_path: Path) -> None:
    """The line the sensor writes for a cut argv reaches the normalized event marked."""
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.events.schema import validate_event

    proc = _proc(tmp_path)
    _process(proc, 9, [b"x"] * 300)
    _code, lines = _run(proc, tmp_path)
    line = next(item for item in lines if item["kind"] == "exec")
    assert line["data"]["truncated"] is True  # type: ignore[index]
    event = normalize(
        "pod", "exec", line["data"], fingerprint=lambda t: "secret:hmac-sha256:" + "0" * 16
    )
    assert event.event["fields"]["truncated"] is True  # type: ignore[index]
    assert "argv_truncated: fields['argv']" in event.limits_hit
    assert validate_event(event.event) == []


def test_a_cut_argv_from_the_sensor_is_stored_marked_and_read_back(tmp_path: Path) -> None:
    """The sensor line goes through the store (redaction included) and is read back marked."""
    from bladerunner.hunt.evidence import read_event
    from tests.test_events_windows import Evidence

    proc = _proc(tmp_path / "p")
    _process(proc, 9, [b"x"] * 300)
    _code, lines = _run(proc, tmp_path)
    line = next(item for item in lines if item["kind"] == "exec")
    store = Evidence(tmp_path / "store")
    seq = store.observe("pod", "exec", line["data"])  # type: ignore[arg-type]
    _digest, content = read_event(store.path, seq)
    payload = content["payload"]
    assert payload["fields"]["truncated"] is True  # type: ignore[index]
    assert "argv_truncated: fields['argv']" in payload["limits_hit"]  # type: ignore[index]


def test_the_emitter_never_writes_a_non_finite_number() -> None:
    """A clock that gives ``nan`` makes ``emit`` fail rather than write ``NaN``, which is not JSON
    and which no reader can take as a time."""
    out = io.StringIO()
    emitter = sensor._Emitter(out, lambda: float("nan"))
    with pytest.raises(ValueError):
        emitter.emit("pod", "exec", {"argv": ["x"], "pid": 1, "uid": 0})
    assert out.getvalue() == ""


# --- a cut leaves no prefix of a secret -----------------------------------------------------------
# A cut can split a token so that no pattern sees it whole: the word at the cut (the run of
# non-space characters before it) is hidden, as the controller's stage does. The values are joined
# at run time, so no line of this file holds a credential shape.

_ALNUM = "Q7w9Zx3Kp2Lm8Nv4Bc6Hd1Fg5Jt0Rs7Yu3Ea9Wi2"  # pragma: allowlist secret - made-up value


def test_a_token_cut_by_the_item_limit_leaves_no_prefix_in_the_output(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    token = "gh" + "p_" + _ALNUM[:36]
    _process(proc, 9, [b"tool", ("a" * 4090 + token).encode()])
    _, events = _run(proc, tmp_path)
    (data,) = [e["data"] for e in events if e["kind"] == "exec"]
    assert "gh" + "p_" not in json.dumps(events)
    assert data["argv"][1].endswith(sensor.OMITTED + sensor.TRUNCATED)
    assert data["truncated"] is True


def test_a_token_cut_by_the_cmdline_byte_limit_leaves_no_prefix_in_the_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan's argv budget is spent: the process gets its first ``MIN_ARGV_BYTES`` only, and
    the token crosses that byte."""
    proc = _proc(tmp_path)
    token = "gh" + "p_" + _ALNUM[:36]
    _process(proc, 9, [b"tool", b"x" * 1000, b"--key " + token.encode()])
    monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 0)
    monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
    _, events = _run(proc, tmp_path)
    (data,) = [e["data"] for e in events if e["kind"] == "exec"]
    assert "gh" + "p_" not in json.dumps(events)
    assert data["argv"] == ["tool", "x" * 1000, "--key " + sensor.OMITTED]
    assert data["truncated"] is True


def test_a_cut_at_an_item_boundary_hides_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cut that falls on a NUL, or right before one, splits no item: the last item is whole and
    kept as it is."""
    monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 0)
    monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
    proc = _proc(tmp_path)
    _process(proc, 8, [b"a" * 1023, b"b" * 50])  # the cut falls just after the first NUL
    _process(proc, 9, [b"c" * 1024, b"d" * 50])  # the cut falls just before the first NUL
    _, events = _run(proc, tmp_path)
    data = {e["data"]["pid"]: e["data"] for e in events if e["kind"] == "exec"}
    assert data[8]["argv"] == ["a" * 1023]
    assert data[9]["argv"] == ["c" * 1024]
    assert data[8]["truncated"] is True and data[9]["truncated"] is True


_SHAPES = {
    "aws": ("", "AK" + "IA" + _ALNUM.upper()[:16]),
    "openai": ("", "s" + "k-" + _ALNUM[:24]),
    "slack": ("", "xo" + "xb-" + _ALNUM[:20]),
    "gitlab": ("", "gl" + "pat-" + _ALNUM[:24]),
    "jwt": ("", "ey" + "J" + _ALNUM[:20] + "." + _ALNUM[:20] + "." + _ALNUM[:20]),
    "bearer": ("Bear" + "er ", _ALNUM[:30]),
    "assigned": ("", "pa" + "ss=" + _ALNUM[:30]),
    # a quoted value holds spaces: cut inside its second word, its first one must not survive
    "single_quoted": ("pa" + "ss='", "Q7w9 Zx3Kp2 Lm8Nv4 Bc6Hd1'"),
    "double_quoted": ("PASS" + 'WORD="', 'Q7w9 Zx3Kp2 Lm8Nv4 Bc6Hd1"'),
}


@pytest.mark.parametrize("name", sorted(_SHAPES))
@pytest.mark.parametrize("limit", ["item", "bytes"])
def test_no_known_token_shape_survives_a_cut_as_a_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, limit: str
) -> None:
    """Each shape, cut after the first eight characters of its value, by either limit: no word
    of what was kept of it reaches the output."""
    head, value = _SHAPES[name]
    kept = (head + value)[: len(head) + 8]
    if limit == "item":
        pad = "." * (sensor.MAX_ARG_CHARS - len(kept) - 1) + " "
        argv = [b"tool", (pad + head + value).encode()]
    else:
        monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 0)
        monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
        pad = "." * (1024 - len(b"tool\0") - len(kept) - 1) + " "
        argv = [b"tool", (pad + head + value).encode()]
    proc = _proc(tmp_path)
    _process(proc, 9, argv)
    _, events = _run(proc, tmp_path)
    (data,) = [e["data"] for e in events if e["kind"] == "exec"]
    written = json.dumps(data)
    assert [word for word in value[:8].split() if word in written] == []
    assert data["truncated"] is True


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_quoted_value_cut_inside_leaves_no_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, quote: str
) -> None:
    """A quoted value may hold spaces: once a cut takes its closing quote, no pattern sees it,
    so the cut hides from its opening quote, not from the last space only."""
    monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 0)
    monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
    value = "plover quartz zephyr walrus"
    item = "pa" + "ss=" + quote + value + quote
    pad = "." * (1024 - len(b"tool\0") - len("pass=") - len("plover quartz ze") - 2) + " "
    proc = _proc(tmp_path)
    _process(proc, 9, [b"tool", (pad + item).encode()])
    _, events = _run(proc, tmp_path)
    (data,) = [e["data"] for e in events if e["kind"] == "exec"]
    written = json.dumps(data)
    assert "plover" not in written and "quartz" not in written
    assert data["argv"][1] == pad + "pa" + "ss=" + sensor.OMITTED


_CUT_NAMES = [
    "pa" + "ss=",
    "pa" + "ss = ",
    "pass" + "word\t=",
    "pass" + "word: ",
    '{"pass' + 'word": ',
]


@settings(max_examples=400, deadline=None)
@given(
    words=st.lists(st.text("abcdefgh", min_size=4, max_size=8), min_size=2, max_size=5),
    quote=st.sampled_from(["'", '"']),
    stray=st.sampled_from(["", "it's ", 'say "hi ', "x='y' ", "a'b\"c "]),
    name=st.sampled_from(_CUT_NAMES),
    escaped=st.booleans(),
    ending=st.sampled_from(["", "\\", "C:\\"]),
    after=st.sampled_from(["", " next", "glued", " TO" + "KEN={q}wwww xxxx{q}"]),
    data=st.data(),
)
def test_a_quoted_value_cut_anywhere_keeps_none_of_its_words(
    words: list[str],
    quote: str,
    stray: str,
    name: str,
    escaped: bool,
    ending: str,
    after: str,
    data: st.DataObject,
) -> None:
    """Wherever a byte cut falls inside a quoted value with spaces, or with no cut at all, none of
    its words is kept: also behind a stray quote earlier in the same item, past an escaped quote in
    the value, with a value that ends in a backslash, and with a closing quote glued to more text.
    A sensitive value after it is never revealed either."""
    value = (" \\" + quote if escaped else " ").join(words) + ending
    head = "tool\0" + stray + name + quote
    raw = (head + value + quote + after.format(q=quote) + "\0").encode()
    cut = data.draw(st.integers(len(head) + 1, len(head) + len(value)) | st.just(len(raw)))
    argv, _ = sensor._bounded_argv(raw[:cut], cut < len(raw))
    secret = words + (after.split() if "glued" in after else []) + ["wwww", "xxxx"]
    assert [word for word in secret if word in argv[1]] == []
    assert sensor.OMITTED in argv[1]


def test_a_stray_quote_before_the_value_does_not_reveal_a_cut_quoted_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unbalanced quote earlier in the item must not pair with the value's opening quote and
    make the cut value look closed."""
    monkeypatch.setattr(sensor, "MAX_SCAN_ARGV_BYTES", 0)
    monkeypatch.setattr(sensor, "MIN_ARGV_BYTES", 1024)
    proc = _proc(tmp_path)
    pid = 20
    for stray, quote in (("it's ", "'"), ('say "hi ', '"')):
        item = stray + "pa" + "ss=" + quote + "plover quartz zephyr walrus" + quote
        kept = len(stray) + len("pass=") + len("plover quartz ze") + 1
        pad = "." * (1024 - len(b"tool\0") - kept - 1) + " "
        _process(proc, pid, [b"tool", (pad + item).encode()])
        pid += 1
    _, events = _run(proc, tmp_path)
    written = json.dumps([e["data"] for e in events if e["kind"] == "exec"])
    # hiding more is allowed: a quote that never closes may hide from the stray one
    assert "plover" not in written and "quartz" not in written


@pytest.mark.parametrize("key", ["password", "PASSWORD", "DB_PASSWORD", "api_key", "token"])
@pytest.mark.parametrize("sep", [": ", ":"])
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("value", ["hunter2", "correct horse battery"])
@pytest.mark.parametrize("closed", [True, False])
def test_a_quoted_colon_value_is_omitted_whole(
    key: str, sep: str, quote: str, value: str, closed: bool
) -> None:
    """``NAME: 'value'`` and ``NAME: "value"``, with spaces or not, closed or open to the item's
    end: the whole value is omitted, none of its words is kept."""
    item = key + sep + quote + value + (quote if closed else "")
    (out,) = sensor._redact([item])
    assert [word for word in value.split() if word in out] == []
    assert sensor.OMITTED in out and out.startswith(key)


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_quoted_equals_value_open_to_the_end_is_omitted_whole(quote: str) -> None:
    (out,) = sensor._redact(["pa" + "ss=" + quote + "correct horse battery"])
    assert out == "pa" + "ss=" + sensor.OMITTED


SPACED_EQUALS = [
    "pass" + "word = plover",
    "pass" + "word =plover",
    "pass" + "word= 'plover quartz'",
    "pa" + "ss ='plover quartz'",
    "api" + "_key = 'plover quartz'",
    "TO" + 'KEN\t=\t"plover quartz"',
]


@pytest.mark.parametrize("item", SPACED_EQUALS)
def test_spaces_around_the_equals_sign_do_not_reveal_the_value(item: str) -> None:
    """Spaces or tabs around ``=`` are allowed, as after a colon: the value is still omitted."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out
    assert out.endswith(sensor.OMITTED)


BACKSLASH_ENDED = [
    "KEY_PATH=x SSH_" + "KEY='C:\\' TO" + "KEN='plover'",
    "SSH_" + "KEY='C:\\keys\\' ; DB_PASS" + "WORD='plover quartz'",
    "pa" + "ss='C:\\' token: 'plover quartz'",
    "KEY=" + '"C:\\" PASS' + 'WORD="plover quartz"',
]


@pytest.mark.parametrize("item", BACKSLASH_ENDED)
def test_a_quoted_value_ending_in_a_backslash_does_not_swallow_the_next_value(item: str) -> None:
    """A quote closes a value only when the end of the item, a space or one of ``,;}])`` follows
    it, and a backslash escapes inside double quotes only: a single-quoted value that ends in a
    backslash closes there, so the next value's opening quote stays an opening quote."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out
    raw = ("tool\0" + item + "\0").encode()
    for cut in range(len("tool\0") + item.index("plover") + 1, len(raw)):
        argv, _ = sensor._bounded_argv(raw[:cut], True)
        assert "plover" not in argv[1] and "quartz" not in argv[1], cut


SINGLE_BACKSLASH_QUOTE = [
    "pass" + "word: 'a\\' plover quartz'",
    "pa" + "ss='a\\' plover quartz' after",
    "{'pass" + "word': 'a\\', plover quartz'}",
    "SSH_" + "KEY='C:\\' TO" + "KEN=' plover quartz'",
]


@pytest.mark.parametrize("item", SINGLE_BACKSLASH_QUOTE)
def test_a_backslash_quote_in_single_quotes_hides_the_rest_of_the_item(item: str) -> None:
    """Inside single quotes ``\\'`` before a delimiter closes the value for a shell and not for
    a language that escapes it: both readings are hidden, so the value runs to the item's end."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out
    raw = ("tool\0" + item + "\0").encode()
    for cut in range(len("tool\0") + item.index("plover") + 1, len(raw)):
        argv, _ = sensor._bounded_argv(raw[:cut], True)
        assert "plover" not in argv[1] and "quartz" not in argv[1], cut


@pytest.mark.parametrize(
    "item",
    [
        "pa" + 'ss="abc"plover quartz',
        "pa" + "ss='abc'plover quartz",
        "pass" + "word: 'abc'plover quartz",
        "pa" + "ss='it\\'s plover quartz'",
        "pass" + 'word: "x\\"plover quartz"',
    ],
)
def test_a_quote_glued_to_more_text_does_not_end_the_value(item: str) -> None:
    """A quote followed by more text is not a closing quote: the value goes on, to a closing
    quote followed by a space, one of ``,;}])`` or the end of the item."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        ('{"pass' + 'word":"x","user":"bob"}', '{"pass' + 'word":"[omitted]","user":"bob"}'),
        ("pa" + "ss='x'; echo after", "pa" + "ss=[omitted]; echo after"),
        ("pa" + "ss='x y' after", "pa" + "ss=[omitted] after"),
    ],
)
def test_a_quote_before_a_delimiter_closes_the_value(item: str, expected: str) -> None:
    (out,) = sensor._redact([item])
    assert out == expected


@pytest.mark.parametrize(
    "item",
    [
        "pa" + "ss=token: QZXJ",
        "pass" + "word =token: QZXJ",
        "pass" + "word = QZkey: XJV",
        "pa" + "ss=QZsecret: 'XJ VQ'",  # pragma: allowlist secret - made-up value
    ],
)
def test_a_colon_assignment_right_after_an_equals_is_omitted_whole(item: str) -> None:
    """``pass=NAME: value``, with or without spaces around ``=``: the colon assignment is the
    value of the ``=`` under one reading and a value of its own under the other, so both go."""
    (out,) = sensor._redact([item])
    assert not any(marker in out for marker in "QZXJV"), out


@pytest.mark.parametrize(
    "item",
    [
        '{"auth_' + "token\": QVZ'VVVV QJXZZ VJZVV'",
        '{"sec' + "ret\": JVJQV'VVX QXQV'",
        '{"TO' + "KEN\": 'QQJJ')JQXZ} ",
        '{"k' + "ey\": 'XJX',JVX} ",
    ],
)
def test_a_cut_reads_a_colon_after_a_quote_as_no_close(item: str) -> None:
    """The cut rule closes a quote before fewer characters than the patterns do: ``:`` and the
    shell's operators do not close it there, so the quote of ``{"name":`` stays open at a cut and
    a value glued to quotes after it (``x'a b'``, ``'a')b``) keeps none of its words."""
    argv, _ = sensor._bounded_argv(("tool\0" + item).encode(), True)
    assert not any(marker in argv[1] for marker in "QZXJV"), argv


@pytest.mark.parametrize(
    "item",
    [
        "api_" + "key =\"VQZQQ XJ JX pwd='VX\" ZXZJJ QQXZQ'",
        "ke" + "y = 'JXQQ VVJXZ ab ; db_secret= ' ZVXXV JQ VXQXX '",
        "ke" + 'y ="XJQV\\" db_secret = " QQ ZX XQV "',
        "pass" + "word: 'QZ VX token=\"JQ' XZ VQ\"",
    ],
)
def test_a_value_opened_inside_another_value_is_omitted_under_both_readings(item: str) -> None:
    """A sensitive assignment inside another's quoted value may open a quote that closes after
    it: one reading ends the outer value first, the other the inner one, so the text up to the
    later end is omitted."""
    (out,) = sensor._redact([item])
    assert not any(marker in out for marker in "QZXJV"), out


@pytest.mark.parametrize(
    "item",
    [
        "TO" + 'KEN: "VJXJQ\\\\\\" ZJXVX", db_secret = JQQ\'JQXX XVZ QV\'',
        "pa" + "ss=QZ'VX JQ'",
        "pa" + "ss: 'QZ VX'",
    ],
)
def test_a_quote_that_ends_a_cut_text_closes_nothing(item: str) -> None:
    """What follows the cut is unknown, so a quote right before it may be glued to more text: the
    value stays open, and is hidden from the start of the word that holds its opening quote."""
    argv, _ = sensor._bounded_argv(("tool\0" + item).encode(), True)
    assert not any(marker in argv[1] for marker in "QZXJV"), argv


@pytest.mark.parametrize(
    "item",
    [
        "db_sec" + "ret = JQQ'JQXX XVZ QV' after",
        "pa" + 'ss=QZ"VX JQ"',
        "pass" + "word: QZ'VX JQ' after",
    ],
)
def test_a_quote_glued_to_an_unquoted_value_continues_it(item: str) -> None:
    """A shell reads ``x'a b'`` as one word, so the quoted part glued to an unquoted value is
    omitted with it, in the node's log and in the stored evidence."""
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.redaction import Redactor

    (out,) = sensor._redact([item])
    event = normalize(
        "pod", "exec", {"argv": ["app", out], "pid": 9, "uid": 1}, fingerprint=lambda t: "x"
    ).event
    stored = json.dumps(Redactor(b"k").redact(event).content)
    assert not any(marker in out + stored for marker in "QZXJV"), out


GLUED_REOPEN = [
    "pa" + 'ss="QZX"J" VQZ XJV ZQJ"',
    "pass" + 'word: "QZX"J" VQZ XJV ZQJ"',
    "pa" + 'ss="QZX"" VQZ XJV ZQJ"',
    "pa" + "ss='QZX'J TO" + "KEN=' VQZ XJV'",
]


@pytest.mark.parametrize("item", GLUED_REOPEN)
def test_a_glued_quote_runs_the_value_to_the_end_of_the_item(item: str) -> None:
    """A quote of the value's kind followed by more text is not a close, and a shell may read the
    next one as an opening quote (``"a"b" c d"`` is ``ab c d``): the value runs to the end of the
    item, uncut and at every cut, in the node's log and in the stored evidence."""
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.redaction import Redactor

    def shown(argv: list[str]) -> str:
        event = normalize(
            "pod", "exec", {"argv": argv, "pid": 9, "uid": 1}, fingerprint=lambda t: "x"
        ).event
        return json.dumps(argv) + json.dumps(Redactor(b"k").redact(event).content)

    raw = ("tool\0" + item + "\0").encode()
    for cut in range(len("tool\0") + item.index("VQZ") + 1, len(raw) + 1):
        argv, _ = sensor._bounded_argv(raw[:cut], cut < len(raw))
        assert not any(marker in shown(argv) for marker in "QZXJV"), cut


SHELL_OPERATORS = [
    "PASS" + "WORD='hunter2'&&TO" + "KEN=' plover quartz'",
    "SSH_" + "KEY='x'|TO" + "KEN=' plover quartz'",
    "pa" + "ss='x'&&to" + 'ken="users\' plover quartz"',
    "pa" + "ss='x'>out TO" + "KEN=' plover quartz'",
    "pa" + "ss='x':TO" + "KEN=' plover quartz'",
]


@pytest.mark.parametrize("item", SHELL_OPERATORS)
def test_a_shell_operator_after_a_close_ends_the_value(item: str) -> None:
    """``&``, ``|``, ``<`` and ``>`` after a quote close the value as a space does, so the
    next value's opening quote stays an opening quote, in the node's log and at every cut."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out
    raw = ("tool\0" + item + "\0").encode()
    for cut in range(len("tool\0") + item.index("plover") + 1, len(raw)):
        argv, _ = sensor._bounded_argv(raw[:cut], True)
        assert "plover" not in argv[1] and "quartz" not in argv[1], cut


@pytest.mark.parametrize(
    "item",
    ["pa" + "ss='hunter2':plover", "SSH_" + "KEY='x':plover", "PASS" + 'WORD="abc":plover'],
)
def test_a_colon_glued_after_a_close_does_not_end_the_value(item: str) -> None:
    """``:`` is not a shell operator: in ``NAME='x':y`` the shell's value is ``x:y``, so the whole
    value is omitted, in the node's log, at every cut and in the stored evidence."""
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.redaction import Redactor

    (out,) = sensor._redact([item])
    assert out == item.split("=")[0] + "=" + sensor.OMITTED
    event = normalize(
        "pod", "exec", {"argv": ["app", out], "pid": 9, "uid": 1}, fingerprint=lambda t: "x"
    ).event
    stored = json.dumps(Redactor(b"k").redact(event).content)
    assert "plover" not in stored
    raw = ("tool\0" + item + "\0").encode()
    for cut in range(len("tool\0") + item.index("plover") + 1, len(raw)):
        argv, _ = sensor._bounded_argv(raw[:cut], True)
        assert "plo" not in argv[1], cut


@pytest.mark.parametrize(
    "item", ["pa" + "ss=QZXtoken:JVQZ", "pa" + "ss=QZXkey:", "SSH_" + "KEY=QZpass:XJV"]
)
def test_a_sensitive_name_inside_an_unquoted_value_does_not_shorten_it(item: str) -> None:
    """Only a spaced ``=`` followed by a whole ``NAME: `` leaves the rest to the colon's pattern:
    a sensitive word inside an unquoted value is part of the value, which is omitted whole, in
    the node's log and in the stored evidence."""
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.redaction import Redactor

    (out,) = sensor._redact([item])
    assert out == item.split("=")[0] + "=" + sensor.OMITTED
    event = normalize(
        "pod", "exec", {"argv": ["app", out], "pid": 9, "uid": 1}, fingerprint=lambda t: "x"
    ).event
    stored = json.dumps(Redactor(b"k").redact(event).content)
    assert not any(marker in stored for marker in "QZXJV")


@pytest.mark.parametrize(
    "item", ["pass" + "word = token: plover", "api" + "_key= pass" + "word: plover"]
)
def test_a_spaced_equals_does_not_take_a_colon_name_as_its_value(item: str) -> None:
    """``password = token: x``: the colon assignment after the ``=`` keeps its value hidden."""
    (out,) = sensor._redact([item])
    assert "plover" not in out


@pytest.mark.parametrize(
    "item",
    [
        "pa" + "ss=$'plover quartz'",
        "PASS" + "WORD=$'plover\\nquartz'",
        "pass" + "word: $'plover quartz'",
        "api" + "_key = $'plover quartz",
    ],
)
def test_a_dollar_quoted_value_is_omitted_whole(item: str) -> None:
    """``$'...'`` is a quoted value: it is omitted whole, not just its ``$``."""
    (out,) = sensor._redact([item])
    assert "plover" not in out and "quartz" not in out


ESCAPED_FORMS = {
    "colon": ("pass" + "word: {q}", "{q}"),
    "equals": ("pa" + "ss={q}", "{q}"),
    "json": ("{{{q}pass" + "word{q}: {q}", "{q}}}"),
}


@pytest.mark.parametrize("form", sorted(ESCAPED_FORMS))
@pytest.mark.parametrize("quote", ["'", '"'])
def test_an_escaped_quote_does_not_end_a_quoted_secret(form: str, quote: str) -> None:
    """Inside double quotes a backslash escapes the next character, so ``\\"`` does not end the
    value; inside single quotes it does not (as in a shell), but ``\\'`` followed by more text is
    not a closing quote either. An escaped backslash before the real closing quote ends it."""
    head, tail = (part.format(q=quote) for part in ESCAPED_FORMS[form])
    inner = " plover quartz" if quote == '"' else "s plover quartz"
    (out,) = sensor._redact([head + "a\\" + quote + inner + tail])
    assert "plover" not in out and "quartz" not in out
    (out,) = sensor._redact([head + "plover\\\\" + tail + " after"])
    assert "plover" not in out and out.endswith(" after")


@settings(max_examples=300, deadline=None)
@given(st.text("ab '\"=:\t\\,}$", max_size=40))
def test_the_sensor_and_the_controller_hide_the_same_part_of_a_cut(text: str) -> None:
    """The sensor cannot import the controller's rule, so it holds a copy: both hide the same
    part of a cut text."""
    import inspect

    from bladerunner.hunt import redaction
    from bladerunner.hunt.redaction import _ASSIGNMENT_MARK, _start_of_cut

    assert sensor._ASSIGNMENT_MARK.pattern == _ASSIGNMENT_MARK.pattern
    for name in ("_open_quote", "_start_of_cut"):
        assert inspect.getsource(getattr(sensor, name)) == inspect.getsource(
            getattr(redaction, name)
        )
    assert sensor._start_of_cut(text) == _start_of_cut(text)
    start = _start_of_cut(text)
    expected = text[:start] + sensor.OMITTED if start < len(text) else text
    assert sensor._hide_cut(text) == expected


# --- the read budget: half of it goes to re-checks ------------------------------------------------


def _flood(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, per_scan: int, ticks: int
) -> list[dict[str, Any]]:
    """Pid 10, whose first 4 KiB of cmdline are full, is reported, then execs in place keeping
    them; each scan ``per_scan`` new processes with a full first 4 KiB appear. The budget holds
    four full reads a scan."""
    monkeypatch.setattr(sensor, "MAX_SCAN_READ_BYTES", 4 * sensor.MAX_CMDLINE_BYTES)
    pad = b"P" * sensor.MAX_KEY_BYTES
    proc = _proc(tmp_path)
    folder = _process(proc, 10, [pad, b"benign"])
    now, out, scans, pids = [1000.0], io.StringIO(), [0], [100]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        if scans[0] == 1:
            (folder / "cmdline").write_bytes(pad + b"\0nc\0-l\0-p\0" + b"4444\0")
        for _ in range(per_scan):
            pids[0] += 1
            _process(proc, pids[0], [pad, b"new"])

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + ticks * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    return _lines(out)  # type: ignore[return-value]


def test_a_flood_of_new_full_head_processes_does_not_starve_a_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More new processes with a full first 4 KiB every scan than the budget reads: the
    processes already checked still get half the reads, the ones checked longest ago first, so
    the exec of pid 10 is reported at the next scan."""
    events = _flood(tmp_path, monkeypatch, per_scan=5, ticks=6)
    tens = [e for e in events if e["kind"] == "exec" and e["data"]["pid"] == 10]
    assert len(tens) == 2
    assert tens[1]["data"]["argv"][-4:] == ["nc", "-l", "-p", "4444"]
    assert tens[1]["ts"] == 1000.0 + sensor.INTERVAL_S  # the scan right after the exec
    reasons = [s["reason"] for s in _statuses(events) if s["status"] == "DEGRADED"]
    assert reasons and reasons[0].startswith("read budget reached")


def test_new_processes_still_get_the_unused_share_of_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no process to re-check, the whole budget goes to new ones: four reads, four new
    processes, all reported in the first scan and nothing deferred."""
    monkeypatch.setattr(sensor, "MAX_SCAN_READ_BYTES", 4 * sensor.MAX_CMDLINE_BYTES)
    proc = _proc(tmp_path)
    for pid in (5, 6, 7, 8):
        _process(proc, pid, [b"q" * 5000])
    _, events = _run(proc, tmp_path)
    assert sorted(e["data"]["pid"] for e in events if e["kind"] == "exec") == [5, 6, 7, 8]
    assert [s for s in _statuses(events) if s["status"] == "DEGRADED"] == []


# --- a cap on net events per scan ----------------------------------------------------------------


def test_the_pod_sensor_caps_net_events_per_scan_and_declares_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A flood of sockets cannot spend the pod source's rate on ``net`` alone: a scan reports at
    most ``MAX_NETS_PER_SCAN`` new connections, after its ``exec`` events, and declares the cap
    once (DEGRADED ``net cap reached``); the rest are reported at the next scans."""
    monkeypatch.setattr(sensor, "MAX_NETS_PER_SCAN", 3)
    proc = _proc(tmp_path)
    rows = [
        f"   {i}: 0100007F:C350 0{i + 1}00000A:01BB 01 00000000:00000000 00:00000000 00000000  1000"
        for i in range(5)
    ]
    (proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st\n" + "\n".join(rows) + "\n", encoding="ascii"
    )
    _process(proc, 6, [b"agent"])
    _, events = _run(proc, tmp_path, ticks=3)
    first = [e for e in events if e["ts"] == 1000.0 and e["source"] == "pod"]
    assert [e["kind"] for e in first] == ["exec", "net", "net", "net", "inventory"]
    nets = [e["data"]["dst"] for e in events if e["kind"] == "net"]
    assert sorted(nets) == sorted(f"10.0.0.{i + 1}" for i in range(5))
    reasons = [s["reason"] for s in _statuses(events) if s["status"] == "DEGRADED"]
    assert reasons == ["net cap reached: 2 connections left for the next scan"]


def test_a_flood_of_new_connections_does_not_starve_one_left_over_by_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connections the cap left are reported before the next scan's new ones, oldest first:
    a flood that lists new sockets ahead of them in ``/proc`` cannot hold them back."""
    monkeypatch.setattr(sensor, "MAX_NETS_PER_SCAN", 3)
    proc = _proc(tmp_path)
    tcp = proc / "net" / "tcp"

    def row(host: int) -> str:
        return f"   0: 0100007F:C350 {host:02X}00000A:01BB 01 00000000:00000000 00:00000000 0  1000"

    rows = [row(host) for host in range(1, 6)]  # 10.0.0.1 to 10.0.0.5: two left by the cap
    tcp.write_text("  sl  local_address rem_address   st\n" + "\n".join(rows) + "\n")
    now, out, scans = [1000.0], io.StringIO(), [0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        scans[0] += 1
        fresh = [row(10 * scans[0] + n) for n in range(4)]  # more new ones than the cap
        rows[:0] = fresh  # listed ahead of the older ones
        tcp.write_text("  sl  local_address rem_address   st\n" + "\n".join(rows) + "\n")

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 3 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    nets = {e["data"]["dst"]: e["ts"] for e in _lines(out) if e["kind"] == "net"}
    # 10.0.0.4 and 10.0.0.5 were left at the first scan: reported at the second, ahead of the flood
    assert nets["10.0.0.4"] == nets["10.0.0.5"] == 1000.0 + sensor.INTERVAL_S


def test_the_documented_bounds_follow_from_the_constants() -> None:
    """The guides say a re-check waits at most ceil(N/64) scans and a scan reports 64 new
    connections: both numbers follow from the sensor's constants."""
    reads = sensor.MAX_SCAN_READ_BYTES // sensor.MAX_CMDLINE_BYTES
    assert int(reads * sensor.RECHECK_SHARE) == 64
    assert sensor.MAX_NETS_PER_SCAN == 64


# --- a destination used again --------------------------------------------------------------------


def _row(dst: int = 10, port: int = 8081, state: str = "01", local: int = 0xC350) -> str:
    """One TCP socket to 10.0.0.``dst``; its local port tells it from another to the same."""
    return (
        f"   0: 0100007F:{local:04X} {dst:02X}00000A:{port:04X} {state} "
        "00000000:00000000 00:00000000 00000000  1000        0 0"
    )


def _scans(
    tmp_path: Path, table: Callable[[int], list[str] | None], scans: int
) -> list[dict[str, Any]]:
    """The events of ``scans`` scans; ``table(n)`` are the sockets open at the n-th, None if they
    cannot be read. The wall clock goes back one second a scan, so nothing may be measured with it,
    and what is written tells its scan: ``1000 - ts``."""
    proc = _proc(tmp_path)
    tcp = proc / "net" / "tcp"
    now, out, done = [0.0], io.StringIO(), [0]

    def show() -> None:
        rows = table(done[0])
        if rows is None:
            tcp.unlink(missing_ok=True)
        else:
            tcp.write_text("  sl  local_address rem_address   st\n" + "\n".join(rows) + "\n")

    def sleep(seconds: float) -> None:
        now[0] += seconds
        done[0] += 1
        show()

    show()
    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: 1000.0 - done[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + (scans - 1) * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    assert done[0] == scans - 1
    return _lines(out)  # type: ignore[return-value]


def _said(events: list[dict[str, Any]], host: int = 10) -> list[int]:
    """The scans that reported a connection to 10.0.0.``host``."""
    nets = [e for e in events if e["kind"] == "net"]
    return [int(1000 - e["ts"]) for e in nets if e["data"]["dst"] == f"10.0.0.{host}"]


_MINUTE = 30  # scans: the least between two reports of one destination, port and state


def test_a_connection_that_stays_open_is_said_once_and_one_that_comes_back_again(
    tmp_path: Path,
) -> None:
    def table(scan: int) -> list[str]:
        back = [] if 3 <= scan < 40 else [_row(10)]
        return [*back, _row(11)]

    events = _scans(tmp_path, table, 200)
    assert _said(events, 10) == [0, 40]
    assert _said(events, 11) == [0]


def test_a_connection_that_comes_back_and_goes_within_the_minute_is_not_said(
    tmp_path: Path,
) -> None:
    """What SECURITY.md declares: the same destination, port and state within 60 s of its report."""
    events = _scans(tmp_path, lambda scan: [_row()] if scan in (0, 10, 11) else [], 100)
    assert _said(events) == [0]


def test_a_connection_that_came_back_within_the_minute_is_said_when_it_ends_if_still_open(
    tmp_path: Path,
) -> None:
    """Else a suspect would hide a lasting connection behind one it closed just before."""
    events = _scans(tmp_path, lambda scan: [] if scan == 5 else [_row()], 200)
    assert _said(events) == [0, _MINUTE]


def test_a_connection_that_comes_and_goes_is_said_once_a_minute_at_most(tmp_path: Path) -> None:
    events = _scans(tmp_path, lambda scan: [_row()] if scan % 2 == 0 else [], 5 * _MINUTE)
    assert _said(events) == [0, 30, 60, 90, 120]


def test_another_connection_to_the_same_place_is_a_new_use_though_the_last_one_is_still_seen(
    tmp_path: Path,
) -> None:
    """A closed socket is listed for a minute (``TIME_WAIT``): an agent that repeats its call every
    few seconds never leaves a scan without one, and what it does is not one lasting connection."""

    def table(scan: int) -> list[str]:
        return [_row(state="06", local=40000 + n) for n in range(scan // 5 + 1)][-6:]

    assert _said(_scans(tmp_path, table, 3 * _MINUTE)) == [0, 30, 60]


def test_sockets_that_could_not_be_read_are_not_closed_ones(tmp_path: Path) -> None:
    events = _scans(tmp_path, lambda scan: None if 40 <= scan < 45 else [_row()], 100)
    assert _said(events) == [0]


def test_what_is_seen_again_waits_behind_what_is_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap of a scan is spent on new connections first: those used again take what is left."""
    monkeypatch.setattr(sensor, "MAX_NETS_PER_SCAN", 3)

    def table(scan: int) -> list[str]:
        if scan < 2:
            return [_row(1), _row(2)]
        if scan < 50:
            return []
        fresh = [_row(100 + n) for n in range(3 * min(scan - 49, 2))]  # three more, twice
        return [_row(1), _row(2), *fresh]

    events = _scans(tmp_path, table, 60)
    assert [_said(events, 100 + n) for n in range(6)] == [[50]] * 3 + [[51]] * 3
    assert _said(events, 1) == _said(events, 2) == [0, 52]


def _socket(host: int, seen: int) -> tuple[str, dict[str, Any]]:
    """As ``sensor._connections`` gives one: what tells it from another, and what is said."""
    return str(seen), {"dst": f"10.0.0.{host}", "port": 443, "proto": "tcp", "state": "X"}


def test_what_is_said_again_in_four_hours_leaves_half_the_room_of_the_events() -> None:
    """A suspect that reuses 200 destinations without end: 48 000 reports at one a minute each, and
    the session has room for some 7 800 events of the pod. The whole run bounds them."""
    nets, said, most_in_a_scan = sensor._Nets(), 0, 0
    for scan in range(int(sensor.LIFETIME_S / sensor.INTERVAL_S)):
        sockets = [_socket(host, scan) for host in range(200)]
        found = nets.scan(sockets, True, scan * sensor.INTERVAL_S)
        said += len(found.say)
        most_in_a_scan = max(most_in_a_scan, len(found.say))
    limits = SensorLimits()
    room = limits.room("pod", "net") // 4096  # each takes a 4 KiB block at least
    most = sensor.REPEATS_AT_ONCE + sensor.LIFETIME_S // 60 * sensor.REPEATS_A_MINUTE
    assert most - 2 * sensor.REPEATS_A_MINUTE <= said - 200 <= most
    assert most <= room / 2
    assert most_in_a_scan <= sensor.MAX_NETS_PER_SCAN
    assert sensor.MAX_NETS_PER_SCAN / sensor.INTERVAL_S < limits.rate


def test_that_some_wait_to_be_said_again_is_written_once_and_is_no_gap(tmp_path: Path) -> None:
    """Each was said before, so no ``not_detected`` rests on what waits."""
    events = _scans(
        tmp_path, lambda scan: [_row(n) for n in range(1, 201) if scan % 2 == 0], 3 * _MINUTE
    )
    (said,) = [s for s in _statuses(events) if "repeat cap" in str(s["reason"])]
    assert said["status"] == "AVAILABLE"
    assert str(said["reason"]).startswith("repeat cap reached: ")  # coverage reads it


def test_who_waited_longest_is_said_first_when_many_come_back(tmp_path: Path) -> None:
    """Reusing other destinations does not hide one: theirs were said later than its own."""

    def table(scan: int) -> list[str]:
        noise = [_row(n) for n in range(11, 211) if scan % 2 == 0]
        return ([_row(10)] if scan == 0 or 1000 <= scan < 1004 else []) + noise

    first, again = _said(_scans(tmp_path, table, 1100))
    # Sixteen a minute: a turn every 4 s.
    assert first == 0 and 1000 <= again < 1004


@pytest.mark.parametrize("whole", [True, False])
def test_the_memory_of_the_connections_is_bounded(
    monkeypatch: pytest.MonkeyPatch, whole: bool
) -> None:
    """Also when no scan could read all the sockets, so that none is ever taken as closed."""
    monkeypatch.setattr(sensor, "MAX_SEEN", 50)
    nets = sensor._Nets()
    for scan in range(100):
        now = scan * sensor.INTERVAL_S
        sockets = [
            (
                f"{scan}-{n}",
                {"dst": f"10.0.{scan % 7}.{n}", "port": 1, "proto": "tcp", "state": "X"},
            )
            for n in range(90)
        ]
        nets.scan(sockets, whole, now)
        assert len(nets._said) <= 50 and len(nets._open) <= 50 and len(nets._again) <= 50
        assert len(nets._new) <= len(sockets)
    assert nets.forgot


def test_a_socket_first_seen_in_a_partial_reading_is_one_connection() -> None:
    nets = sensor._Nets()
    assert len(nets.scan([_socket(1, 1)], True, 0.0).say) == 1
    said = [nets.scan([_socket(1, 1), _socket(1, 2)], False, at).say for at in range(2, 400, 2)]
    assert sum(map(len, said)) == 1  # the second socket is one more use, once


def test_a_use_that_waits_for_its_turn_outlives_a_partial_reading() -> None:
    """K-m1: what was not listed then may be open, and it is not a new use when it is listed again."""
    for partial in ([], [_socket(2, 1)]):
        nets = sensor._Nets()
        nets.scan([_socket(1, 1)], True, 0.0)
        nets.scan([], True, 2.0)
        nets.scan([_socket(1, 2)], True, 4.0)  # used again, and it waits for a minute
        assert _socket(1, 1)[1] not in nets.scan(partial, False, 6.0).say
        said = [nets.scan([_socket(1, 2)], True, at).say for at in range(8, 200, 2)]
        assert sum(map(len, said)) == 1
    nets = sensor._Nets()
    nets.scan([_socket(1, 1)], True, 0.0)
    nets.scan([_socket(1, 2)], True, 2.0)
    assert nets.scan([], False, 100.0).say == []  # nothing is said of what is not listed
    nets.scan([], True, 102.0)
    assert nets._again == set()  # a whole reading says that it closed


def test_noise_that_puts_off_a_use_is_always_declared() -> None:
    """Security S-I1 and G-2: whatever the noise, a use that waits for its turn is counted, also
    when new destinations fill every scan and nothing is left over."""
    for noise, fresh in ((100, 0), (1000, 0), (64, 64)):
        nets = sensor._Nets()
        nets.scan([_socket(0, 0)], True, 0.0)
        for scan in range(1, 1 + noise // 50 + 1):
            many = [_socket(1 + n, 0) for n in range(min(noise, 50 * scan))]
            nets.scan(many, True, scan * 2.0)
        new = [(str(n), {**_socket(0, 0)[1], "port": 1000 + n}) for n in range(fresh)]
        back = [*(_socket(n, 9) for n in range(noise + 1)), *new]
        found = nets.scan(back, True, 600.0)
        assert found.say != [] and found.waiting > 0, (noise, fresh)
