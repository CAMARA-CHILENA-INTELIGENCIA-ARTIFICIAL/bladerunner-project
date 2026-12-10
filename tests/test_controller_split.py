# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""One module per process, and a controller that knows no key (ADR-014 as amended).

The controller, engine, granter and actuator mains live each in its own module; only the
actuator's module constructs the k8s actuator and only the granter's the granter. The
controller's config has no key file and its process never opens one. ``bladerunner-ctl`` is the
stdlib operator command inside the image; in this batch it has ``status`` only.
"""

from __future__ import annotations

import ast
import io
import json
import socket
import threading
from collections.abc import Iterator
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import tomllib

from bladerunner.controller import ctl
from bladerunner.controller.server import ControlServer
from bladerunner.controller.settings import ControllerSettings

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bladerunner"
SCRIPTS = {
    "bladerunner-controller": "bladerunner.controller.controller_process:main",
    "bladerunner-engine": "bladerunner.engine.engine_process:main",
    "bladerunner-granter": "bladerunner.controller.granter_process:main",
    "bladerunner-actuator": "bladerunner.controller.actuator_process:main",
    "bladerunner-ctl": "bladerunner.controller.ctl:main",
}
CONSTRUCTED_ONLY_IN = {
    "QuarantineLabelActuator": "controller/actuator_process.py",
    "Granter": "controller/granter_process.py",
    "EngineSessions": "engine/engine_process.py",
}


def test_each_process_has_its_own_entry_module() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    scripts = project["project"]["scripts"]
    assert {name: scripts.get(name) for name in SCRIPTS} == SCRIPTS


def _constructions() -> Iterator[tuple[str, str]]:
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in CONSTRUCTED_ONLY_IN
            ):
                yield node.func.id, path.relative_to(SRC).as_posix()


def test_the_actuator_the_granter_and_the_sessions_are_built_only_in_their_process() -> None:
    found = set(_constructions())
    assert found == {(name, module) for name, module in CONSTRUCTED_ONLY_IN.items()}


def _imports(module: str) -> set[str]:
    path = SRC / module
    assert path.exists(), f"{module} is missing"
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text("utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            names |= {f"{node.module}.{alias.name}" for alias in node.names}
        elif isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
    return names


def test_the_controller_process_cannot_reach_a_key() -> None:
    fields = set(ControllerSettings.__dataclass_fields__)
    assert not [f for f in fields if f.startswith("k_") or "key" in f]
    assert {"resolver_socket", "engine_uid"} <= fields
    assert "evidence_dir" not in fields
    imports = _imports("controller/controller_process.py")
    banned = ("load_order_key", "OrderKey", "policy.capability", "approval", "engine.")
    assert not [name for name in imports if any(b in name for b in banned)]


@pytest.fixture
def control_socket() -> Iterator[tuple[int, list[object]]]:
    seen: list[object] = []

    def status(args: Any) -> object:
        seen.append(args)
        return {"process": "controller", "engine": {"sessions": []}}

    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(listener, {"status": status}, authorize=lambda c: True, timeout_s=2)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1]), seen
    finally:
        server.close()
        thread.join(5)


def test_ctl_status_asks_the_controller_socket(control_socket: tuple[int, list[object]]) -> None:
    port, seen = control_socket
    out = io.StringIO()
    with redirect_stdout(out):
        code = ctl.main(
            ["status"], connect=lambda: socket.create_connection(("127.0.0.1", port), timeout=5)
        )
    assert code == 0
    assert json.loads(out.getvalue()) == {"process": "controller", "engine": {"sessions": []}}
    assert seen == [{}]


def test_ctl_reports_an_unreachable_controller_with_exit_1() -> None:
    def refuse() -> socket.socket:
        raise ConnectionRefusedError("no controller")

    out = io.StringIO()
    with redirect_stdout(out):
        assert ctl.main(["status"], connect=refuse) == 1
