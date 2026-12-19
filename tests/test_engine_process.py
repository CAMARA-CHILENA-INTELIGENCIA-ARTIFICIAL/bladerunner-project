# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine process runs CCHIA in its sessions when its configuration has a ``cchia`` section
(ADR-017), and says so in ``status``; without one no session is assessed, and ``status`` says
that too, never that a session was assessed clean."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner import cchia
from bladerunner.approval import sshsig
from bladerunner.controller.settings import ConfigError, EngineSettings
from bladerunner.engine.engine_process import build_engine
from bladerunner.hunt.evidence import timeline
from tests.cchia_fakes import fake_entry
from tests.test_controller_processes import _engine_settings, _fields, _keys, _write
from tests.test_events_schema_cchia import CCHIA_SCHEMAS


@pytest.fixture(autouse=True)
def _forget_the_signer() -> Iterator[None]:
    """``build_engine`` configures the process's ssh-keygen (a path under tmp_path): later tests
    must find the real one."""
    yield
    sshsig._forget_binary()


@pytest.fixture(autouse=True)
def _fakes_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests run a fake CCHIA: the closed list of installed paths names it, in place of the
    image's (``test_only_the_installed_paths_are_accepted`` checks the real list)."""
    import sys

    from bladerunner.controller import settings

    # In-engine CCHIA, for these tests only: a deployment refuses the section (ADR-017 item 8).
    monkeypatch.setattr(settings, "CCHIA_OWN_CONTAINER", True, raising=False)
    monkeypatch.setattr(
        settings,
        "CCHIA_INSTALLED",
        {
            "python": sys.executable,
            "entry": str(tmp_path / "skill" / "scripts" / "fake_cchia_fail.py"),
            "kubectl": "/opt/cchia-bin/kubectl",
        },
    )


def _skill(tmp_path: Path) -> Path:
    """A CCHIA skill folder: the fake that fails, and the real schemas next to it."""
    skill = tmp_path / "skill"
    shutil.copytree(CCHIA_SCHEMAS, skill / "schemas")
    entry = fake_entry(skill / "scripts", "fail")
    return entry


def _section(tmp_path: Path, **changes: object) -> dict[str, object]:
    import sys

    return {
        "python": sys.executable,
        "entry": str(_skill(tmp_path)),
        "kubectl": None,
        "collectors": [],
        "before_deadline_s": 15,
        "after_deadline_s": 90,
        **changes,
    }


def _with_cchia(tmp_path: Path, section: object) -> EngineSettings:
    base = _fields(_engine_settings(tmp_path))
    return EngineSettings.load(_write(tmp_path, "engine-cchia.json", {**base, "cchia": section}))


def test_the_engine_builds_a_cchia_assessor_from_its_config(tmp_path: Path) -> None:
    runtime = build_engine(_with_cchia(tmp_path, _section(tmp_path)), load_key=_keys)
    assert runtime.sessions.assessed
    assert runtime.handlers["status"]({})["cchia"] == "on"
    assessor = runtime.sessions._assessor
    assert isinstance(assessor, cchia.CchiaAssessor)
    assert assessor._deadlines == {"before": 15.0, "after": 90.0}
    assert assessor._config.collectors == ()
    session = runtime.sessions.open(
        namespace="agents", kind="Pod", name="suspect-0", ttl=timedelta(minutes=5), opened_by="ana"
    )
    try:
        folder = Path(runtime.settings.evidence_dir) / session.info.session_id
        found = [e for e in timeline(folder, source="session") if e["type"] == "cchia_unavailable"]
        assert [(e["payload"]["phase"], e["payload"]["reason"]) for e in found] == [
            ("before", "failed")
        ]
    finally:
        runtime.sessions.abort(session.info.session_id, "ana")
        runtime.grant_sender.close()


def test_without_a_cchia_config_sessions_have_no_assessor_and_status_says_so(
    tmp_path: Path,
) -> None:
    settings = _engine_settings(tmp_path)
    assert settings.cchia is None
    runtime = build_engine(settings, load_key=_keys)
    assert not runtime.sessions.assessed
    assert runtime.handlers["status"]({})["cchia"] == "off"
    # A null section is the same as none.
    nulled = build_engine(_with_cchia(tmp_path, None), load_key=_keys)
    assert nulled.handlers["status"]({})["cchia"] == "off"


@pytest.mark.parametrize(
    "change",
    [
        {"before_deadline_s": 21},  # ADR-017 item 4: at most 20 s
        {"before_deadline_s": 0},
        {"after_deadline_s": 121},
        {"after_deadline_s": True},
        {"python": "relative/python"},
        {"entry": 3},
        {"kubectl": "relative"},
        # Only the installed paths (root's, under /opt): never one the engine can write.
        {"python": "/usr/local/bin/python3"},
        {"entry": "/tmp/x.py"},
        {"kubectl": "/tmp/kubectl"},
        {"collectors": ["kubectl-shell"]},
        # Collectors need the session's CCHIA token from the granter (TASK-034 e4): not yet.
        {"collectors": ["kubectl-rbac"], "kubectl": "/opt/cchia-bin/kubectl"},
        {"unknown": 1},
    ],
)
def test_the_cchia_section_is_checked_field_by_field(
    tmp_path: Path, change: dict[str, object]
) -> None:
    section = {**_section(tmp_path), **change}
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, section)


def test_a_cchia_section_missing_a_field_is_refused(tmp_path: Path) -> None:
    section = _section(tmp_path)
    del section["after_deadline_s"]
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, section)
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, [section])


def test_a_cchia_section_whose_schema_is_unusable_stops_the_engine(tmp_path: Path) -> None:
    section = _section(tmp_path)
    (Path(str(section["entry"])).parent.parent / "schemas" / "assessment.schema.json").write_text(
        json.dumps({"type": 3}), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        build_engine(_with_cchia(tmp_path, section), load_key=_keys)


def test_only_the_installed_paths_are_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.controller import settings

    monkeypatch.undo()  # the real closed list
    assert settings.CCHIA_INSTALLED == {
        "python": cchia.IMAGE_PYTHON.as_posix(),
        "entry": cchia.IMAGE_ENTRY.as_posix(),
        "kubectl": cchia.IMAGE_KUBECTL.as_posix(),
    }
    assert all(path.startswith("/opt/") for path in settings.CCHIA_INSTALLED.values())


def test_the_engine_module_docstring_is_whole() -> None:
    from bladerunner.engine import engine_process

    lines = (engine_process.__doc__ or "").splitlines()
    assert all(len(line.split()) > 2 for line in lines if line.strip())  # no stray fragment


def test_the_default_config_names_the_image_paths() -> None:
    config = cchia.default_config(Path("/"), installed=True)
    assert (config.python, config.entry) == (cchia.IMAGE_PYTHON, cchia.IMAGE_ENTRY)
    assert config.kubectl == cchia.IMAGE_KUBECTL  # the pinned copy, for the collectors of e4
    assert cchia.IMAGE_KUBECTL == Path("/opt/cchia-bin/kubectl")
    local: Any = cchia.default_config(Path("/repo"))
    assert local.entry == Path("/repo") / cchia.SUBMODULE / "scripts" / "cchia.py"


def test_a_cchia_section_is_refused_until_cchia_has_its_own_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fix round 2 (N-3): CCHIA never runs in the engine's process, with its keys and every
    session's evidence (ADR-017 item 8): until its container exists (TASK-034 e4), the engine
    refuses to load a ``cchia`` section, however valid."""
    from bladerunner.controller import settings

    monkeypatch.setattr(settings, "CCHIA_OWN_CONTAINER", False)
    with pytest.raises(ConfigError, match="own container"):
        _with_cchia(tmp_path, _section(tmp_path))
    assert _with_cchia(tmp_path, None).cchia is None  # no section: nothing to refuse
