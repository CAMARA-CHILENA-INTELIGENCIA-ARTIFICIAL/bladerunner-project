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
from bladerunner.cchia import remote
from bladerunner.controller.settings import (
    CCHIA_INSTALLED,
    ConfigError,
    EngineSettings,
    cchia_switch,
)
from bladerunner.engine import engine_process
from bladerunner.engine.engine_process import build_engine
from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.lifecycle import Event
from bladerunner.policy.loader import load_policy
from tests.detector_events import PROFILE_BYTES, PROFILE_DOCUMENT
from tests.test_controller_processes import POLICIES, _engine_settings, _fields, _keys, _write
from tests.test_events_schema_cchia import CCHIA_SCHEMAS


@pytest.fixture(autouse=True)
def _forget_the_signer() -> Iterator[None]:
    """``build_engine`` configures the process's ssh-keygen (a path under tmp_path): later tests
    must find the real one."""
    yield
    sshsig._forget_binary()


@pytest.fixture(autouse=True)
def _fakes_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The schemas are read from this repository's submodule, in place of the image's folder
    (``test_only_the_installed_paths_are_accepted`` checks the real list)."""
    from bladerunner.controller import settings

    entry = str(tmp_path / "skill" / "scripts" / "cchia.py")
    monkeypatch.setattr(settings, "CCHIA_INSTALLED", {**settings.CCHIA_INSTALLED, "entry": entry})


def _section(tmp_path: Path, **changes: object) -> dict[str, object]:
    skill = tmp_path / "skill"
    if not skill.exists():
        shutil.copytree(CCHIA_SCHEMAS, skill / "schemas")
    return {
        "socket": str(tmp_path / "cchia.sock"),
        "container_uid": 10003,
        "output_dir": str(tmp_path / "output"),
        "entry": str(skill / "scripts" / "cchia.py"),
        "before_deadline_s": 15,
        "after_deadline_s": 90,
        **changes,
    }


def _with_cchia(tmp_path: Path, section: object) -> EngineSettings:
    base = _fields(_engine_settings(tmp_path))
    return EngineSettings.load(_write(tmp_path, "engine-cchia.json", {**base, "cchia": section}))


ON = {"BLADERUNNER_CCHIA": "on"}


@pytest.mark.parametrize("env", [{}, {"BLADERUNNER_CCHIA": "off"}])
def test_a_session_with_cchia_off_says_so_in_its_evidence(
    tmp_path: Path, env: dict[str, str]
) -> None:
    """Off by configuration is its own event: neither a pass that failed (``cchia_unavailable``)
    nor an assessment, and nothing in it can be read as "no findings"."""
    runtime = build_engine(_with_cchia(tmp_path, _section(tmp_path)), load_key=_keys, env=env)
    assert not runtime.sessions.assessed
    assert runtime.handlers["status"]({})["cchia"] == "off"
    session = runtime.sessions.open(
        namespace="agents", kind="Pod", name="agent-0", ttl=timedelta(minutes=5), opened_by="test"
    )
    session.apply(Event.ABORT, actor="test")
    folder = Path(_engine_settings(tmp_path).evidence_dir) / session.info.session_id
    found = [e for e in timeline(folder, source="session") if e["type"].startswith("cchia")]
    assert [(e["type"], e["payload"]) for e in found] == [
        ("cchia_off", {"status": "not_run", "reason": "disabled_by_configuration"})
    ]


def test_the_engine_command_reads_the_switch_from_its_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _with_cchia(tmp_path, _section(tmp_path))
    built: list[Any] = []
    monkeypatch.setattr(engine_process, "load_order_key", _keys)
    monkeypatch.setattr(
        engine_process, "_main", lambda argv, name, load, build: built.append(build(settings)) or 0
    )
    monkeypatch.delenv("BLADERUNNER_CCHIA", raising=False)
    assert engine_process.main([]) == 0
    monkeypatch.setenv("BLADERUNNER_CCHIA", "on")
    assert engine_process.main([]) == 0
    assert [runtime.sessions.assessed for runtime in built] == [False, True]


def test_the_switch_takes_on_or_off_and_on_needs_the_section(tmp_path: Path) -> None:
    for value in ("", "true", "ON", "1"):
        with pytest.raises(ConfigError, match="BLADERUNNER_CCHIA"):
            cchia_switch({"BLADERUNNER_CCHIA": value})
    assert cchia_switch(ON) is True
    assert cchia_switch({}) is cchia_switch({"BLADERUNNER_CCHIA": "off"}) is False
    with pytest.raises(ConfigError, match="section"):
        build_engine(_engine_settings(tmp_path), load_key=_keys, env=ON)


def test_the_engine_hands_cchia_to_its_container_never_to_its_own_process(tmp_path: Path) -> None:
    """ADR-017 item 8: with a section the assessor is the container's. Without a granter no token
    comes, and the pass says so."""
    runtime = build_engine(_with_cchia(tmp_path, _section(tmp_path)), load_key=_keys, env=ON)
    assert runtime.sessions.assessed
    assert runtime.handlers["status"]({})["cchia"] == "on"
    assessor = runtime.sessions._assessor
    assert isinstance(assessor, remote.ContainerAssessor)
    assert assessor._deadlines == {"before": 15.0, "after": 90.0}
    session = runtime.sessions.open(
        namespace="agents", kind="Pod", name="suspect-0", ttl=timedelta(minutes=5), opened_by="ana"
    )
    try:
        folder = Path(runtime.settings.evidence_dir) / session.info.session_id
        found = [e for e in timeline(folder, source="session") if e["type"] == "cchia_unavailable"]
        assert [(e["payload"]["phase"], e["payload"]["reason"]) for e in found] == [
            ("before", "no_credential")
        ]
    finally:
        runtime.sessions.abort(session.info.session_id, "ana")
        runtime.grant_sender.close()


def test_the_engine_checks_the_uid_of_the_cchia_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.engine import engine_process

    asked: list[tuple[Path, int]] = []

    def client(path: Path, uid: int, timeout_s: float) -> object:
        asked.append((path, uid))
        raise ConnectionRefusedError

    monkeypatch.setattr(engine_process, "checked_unix_client", client)
    settings = _with_cchia(tmp_path, _section(tmp_path))
    assessor: Any = engine_process.cchia_assessor(settings.cchia, lambda *a, **k: (None, "x"))
    with pytest.raises(ConnectionRefusedError):
        assessor._connect()
    assert asked == [(tmp_path / "cchia.sock", 10003)]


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
        {"before_deadline_s": 11},  # no time left to run once the cleanups are taken out
        {"before_deadline_s": 0},
        {"after_deadline_s": 121},
        {"after_deadline_s": True},
        {"socket": "relative.sock"},
        {"output_dir": 3},
        {"container_uid": 0},
        {"entry": "/tmp/x.py"},
        {"unknown": 1},
        # How CCHIA ran in the engine's own process: no longer a section.
        {"python": "/opt/cchia-venv/bin/python", "kubectl": None, "collectors": []},
    ],
)
def test_the_cchia_section_is_checked_field_by_field(
    tmp_path: Path, change: dict[str, object]
) -> None:
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, {**_section(tmp_path), **change})


def test_the_controller_cannot_answer_for_the_cchia_container(tmp_path: Path) -> None:
    uid = _engine_settings(tmp_path).controller_uid
    with pytest.raises(ConfigError, match="its own|CCHIA's own"):
        _with_cchia(tmp_path, _section(tmp_path, container_uid=uid))


@pytest.mark.parametrize("field", ["socket", "container_uid", "output_dir", "entry"])
def test_cchia_cannot_be_turned_on_without_its_container(tmp_path: Path, field: str) -> None:
    section = _section(tmp_path)
    del section[field]
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, section)
    with pytest.raises(ConfigError):
        _with_cchia(tmp_path, [section])


def test_a_cchia_section_whose_schema_is_unusable_stops_the_engine(tmp_path: Path) -> None:
    section = _section(tmp_path)
    (tmp_path / "skill" / "schemas" / "assessment.schema.json").write_text(
        json.dumps({"type": 3}), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        build_engine(_with_cchia(tmp_path, section), load_key=_keys, env=ON)


def _container_config(**changes: object) -> dict[str, object]:
    return {
        "socket": "/run/bladerunner/cchia/cchia.sock",
        "engine_uid": 10002,
        "work_dir": "/run/bladerunner/cchia-work",
        "output_dir": "/run/bladerunner/cchia-output",
        "ca_file": "/etc/bladerunner/api/ca.crt",
        **dict(CCHIA_INSTALLED),
        "collectors": ["kubectl-rbac"],
        **changes,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"python": "/tmp/python"},
        {"kubectl": None},
        {"collectors": []},  # without collectors it has nothing to read
        {"collectors": ["kubectl-cluster"]},
        {"collectors": "kubectl-rbac"},
        {"engine_uid": 0},
        {"work_dir": "work"},
        {"token": "x"},
    ],
)
def test_the_containers_config_is_checked_field_by_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: dict[str, object]
) -> None:
    from bladerunner.controller import settings

    monkeypatch.setattr(settings, "CCHIA_INSTALLED", CCHIA_INSTALLED)
    good = settings.CchiaContainerSettings.load(_write(tmp_path, "c.json", _container_config()))
    assert good.collectors == ("kubectl-rbac",)
    with pytest.raises(ConfigError):
        settings.CchiaContainerSettings.load(
            _write(tmp_path, "c.json", _container_config(**change))
        )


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


@pytest.mark.parametrize(
    ("host", "known"), [("10.96.0.1", True), ("172.20.0.1", False)], ids=["its_own", "anothers"]
)
def test_the_engine_compares_the_declared_api_server_with_its_clusters(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, host: str, known: bool
) -> None:
    """The kubelet gives every container the address of the ``kubernetes`` Service."""
    folder = tmp_path / "policy"
    shutil.copytree(POLICIES, folder)
    (folder / "detectors.json").write_bytes(PROFILE_BYTES)
    env = {"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": "443"}
    runtime = build_engine(
        _engine_settings(tmp_path, policy_dir=str(folder)), load_key=_keys, env=env
    )
    assert runtime.sessions.policy.detectors.knows_apiserver is known
    assert ("apiserver_endpoints" in caplog.text) is not known
    assert runtime.sessions.policy.sha256 == load_policy(folder).sha256


@pytest.mark.parametrize("missing", ["apiserver_endpoints", "apiserver_direct_endpoints"])
def test_the_engine_says_that_an_address_of_the_api_server_is_not_declared(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, missing: str
) -> None:
    folder = tmp_path / "policy"
    shutil.copytree(POLICIES, folder)
    document = dict(PROFILE_DOCUMENT)
    if missing == "apiserver_endpoints":
        document[missing] = []
    else:
        del document[missing]
    (folder / "detectors.json").write_bytes(json.dumps(document).encode())
    runtime = build_engine(_engine_settings(tmp_path, policy_dir=str(folder)), load_key=_keys)
    assert not runtime.sessions.policy.detectors.knows_apiserver
    other = {"apiserver_endpoints", "apiserver_direct_endpoints"} - {missing}
    assert missing in caplog.text and not any(name in caplog.text for name in other)
