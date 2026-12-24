# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The process configuration (C16): each main reads one JSON file whose path it is given, and
the capability keys from mounted files whose owner and mode are checked. Anything missing,
unknown or loose fails closed."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bladerunner.controller.files import (
    FileTrustError,
    load_order_key,
    read_private_file,
    trust_problem,
)
from bladerunner.controller.settings import (
    ActuatorSettings,
    ConfigError,
    ControllerSettings,
    EngineSettings,
    GranterSettings,
    read_config,
)
from bladerunner.policy.capability import OrderKey

POSIX = os.name == "posix"
REG = 0o100000
DIR = 0o040000


# --- the trust check of a private file ---------------------------------------------------


def _stat(mode: int, uid: int = 1000) -> Any:
    return SimpleNamespace(st_mode=mode, st_uid=uid)


@pytest.mark.parametrize(
    ("stat", "problem"),
    [
        (_stat(REG | 0o400), None),
        (_stat(REG | 0o440, uid=0), None),  # a Secret volume: root, group fsGroup, 0440
        (_stat(REG | 0o600), None),
        (_stat(DIR | 0o700), "not_regular"),
        (_stat(REG | 0o400, uid=1234), "bad_owner"),
        (_stat(REG | 0o460), "writable_by_others"),
        (_stat(REG | 0o602), "writable_by_others"),
        (_stat(REG | 0o404), "readable_by_others"),
    ],
)
def test_the_trust_check_of_a_key_file(stat: Any, problem: str | None) -> None:
    assert trust_problem(stat, euid=1000) == problem


@pytest.mark.skipif(POSIX, reason="the Windows refusal")
def test_private_files_are_read_on_posix_only(tmp_path: Path) -> None:
    path = tmp_path / "key"
    path.write_bytes(b"k" * 32)
    with pytest.raises(FileTrustError):
        read_private_file(path, 64)
    with pytest.raises(FileTrustError):
        load_order_key(path)


@pytest.mark.skipif(not POSIX, reason="POSIX file modes; run in the Linux container")
def test_a_private_key_file_is_read_through_the_secret_volume_link(tmp_path: Path) -> None:
    data = tmp_path / "..data"
    data.mkdir()
    real = data / "k_act"
    real.write_bytes(b"k" * 32 + b"\n")
    real.chmod(0o400)
    link = tmp_path / "k_act"
    link.symlink_to(real)
    key = load_order_key(link)
    assert type(key) is OrderKey
    assert read_private_file(link, 64) == b"k" * 32 + b"\n"


@pytest.mark.skipif(not POSIX, reason="POSIX file modes; run in the Linux container")
def test_a_loose_or_large_or_short_key_file_is_refused(tmp_path: Path) -> None:
    loose = tmp_path / "loose"
    loose.write_bytes(b"k" * 32)
    loose.chmod(0o644)
    with pytest.raises(FileTrustError, match="readable_by_others"):
        load_order_key(loose)
    large = tmp_path / "large"
    large.write_bytes(b"k" * 100)
    large.chmod(0o600)
    with pytest.raises(FileTrustError, match="too_large"):
        read_private_file(large, 64)
    short = tmp_path / "short"
    short.write_bytes(b"k" * 8)
    short.chmod(0o600)
    with pytest.raises(FileTrustError, match="bad_key"):
        load_order_key(short)
    with pytest.raises(FileTrustError, match="unreadable"):
        load_order_key(tmp_path / "absent")


# --- the configuration files ----------------------------------------------------------------


def _write(tmp_path: Path, value: object, raw: bytes | None = None) -> Path:
    path = tmp_path / "config.json"
    path.write_bytes(raw if raw is not None else json.dumps(value).encode())
    return path


CONTROLLER = {
    "cluster": "kind-bladerunner",
    "policy_dir": "/etc/bladerunner/policy",
    "control_socket": "/run/bladerunner/control/control.sock",
    "engine_socket": "/run/bladerunner/engine/engine.sock",
    "resolver_socket": "/run/bladerunner/resolver/resolver.sock",
    "engine_uid": 10002,
    "sensor_image": "bladerunner-pod-sensor@sha256:" + "ab" * 32,
}
ENGINE = {
    "cluster": "kind-bladerunner",
    "evidence_dir": "/var/lib/bladerunner/evidence",
    "resolver_socket": "/run/bladerunner/resolver/resolver.sock",
    "policy_dir": "/etc/bladerunner/policy",
    "signer_config": "/etc/bladerunner/signer/config.json",
    "k_act_file": "/etc/bladerunner/keys/act/k_act",
    "k_grant_file": "/etc/bladerunner/keys/grant/k_grant",
    "actuator_url": "http://bladerunner-actuator.bladerunner-system.svc:8080",
    "granter_url": "http://bladerunner-granter.bladerunner-system.svc:8080",
    "engine_socket": "/run/bladerunner/engine/engine.sock",
    "controller_uid": 10001,
}
GRANTER = {
    "k_grant_file": "/etc/bladerunner/keys/grant/k_grant",
    "namespaces": ["agents"],
    "listen_host": "0.0.0.0",  # nosec B104 - a test value; the pod's own address
    "listen_port": 8080,
}
ACTUATOR = {
    "k_act_file": "/etc/bladerunner/keys/act/k_act",
    "listen_host": "0.0.0.0",  # nosec B104 - a test value
    "listen_port": 8080,
    "stopper_image": "bladerunner-pod-stopper@sha256:" + "a" * 64,
    "ptrace_scope": 1,
}


def test_each_process_reads_its_own_fields(tmp_path: Path) -> None:
    controller = ControllerSettings.load(_write(tmp_path, CONTROLLER))
    assert controller.cluster == "kind-bladerunner"
    assert controller.engine_socket == "/run/bladerunner/engine/engine.sock"
    engine = EngineSettings.load(_write(tmp_path, ENGINE))
    assert (engine.signer_config, engine.controller_uid) == (ENGINE["signer_config"], 10001)
    granter = GranterSettings.load(_write(tmp_path, GRANTER))
    assert granter.namespaces == frozenset({"agents"})
    actuator = ActuatorSettings.load(_write(tmp_path, ACTUATOR))
    assert actuator.listen_port == 8080
    assert (actuator.stopper_image, actuator.ptrace_scope) == (ACTUATOR["stopper_image"], 1)


@pytest.mark.parametrize(
    ("kind", "base"),
    [
        (ControllerSettings, CONTROLLER),
        (EngineSettings, ENGINE),
        (GranterSettings, GRANTER),
        (ActuatorSettings, ACTUATOR),
    ],
)
def test_a_missing_or_unknown_field_fails_closed(tmp_path: Path, kind: Any, base: dict) -> None:
    for field in base:
        partial = {k: v for k, v in base.items() if k != field}
        with pytest.raises(ConfigError):
            kind.load(_write(tmp_path, partial))
    with pytest.raises(ConfigError):
        kind.load(_write(tmp_path, {**base, "token": "x"}))


@pytest.mark.parametrize(
    ("kind", "base", "field", "value"),
    [
        (ControllerSettings, CONTROLLER, "cluster", "Not A Label"),
        (ControllerSettings, CONTROLLER, "policy_dir", "relative/dir"),
        (ControllerSettings, CONTROLLER, "evidence_dir", 3),
        (EngineSettings, ENGINE, "actuator_url", "https://actuator:8443"),
        (EngineSettings, ENGINE, "granter_url", "ftp://granter"),
        (EngineSettings, ENGINE, "controller_uid", 0),
        (EngineSettings, ENGINE, "controller_uid", True),
        (GranterSettings, GRANTER, "namespaces", []),
        (GranterSettings, GRANTER, "namespaces", ["Bad_NS"]),
        (GranterSettings, GRANTER, "namespaces", "agents"),
        (GranterSettings, GRANTER, "listen_port", 0),
        (GranterSettings, GRANTER, "listen_port", 70000),
        (ActuatorSettings, ACTUATOR, "listen_host", ""),
        (ActuatorSettings, ACTUATOR, "k_act_file", "k_act"),
        (ActuatorSettings, ACTUATOR, "stopper_image", "bladerunner-pod-stopper:latest"),
        (ActuatorSettings, ACTUATOR, "stopper_image", "bladerunner-pod-sensor@sha256:" + "a" * 64),
        (ActuatorSettings, ACTUATOR, "ptrace_scope", True),
        (ActuatorSettings, ACTUATOR, "ptrace_scope", -1),
        (ActuatorSettings, ACTUATOR, "ptrace_scope", 4),
        (ActuatorSettings, ACTUATOR, "ptrace_scope", "1"),
    ],
)
def test_a_malformed_field_fails_closed(
    tmp_path: Path, kind: Any, base: dict, field: str, value: object
) -> None:
    with pytest.raises(ConfigError):
        kind.load(_write(tmp_path, {**base, field: value}))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"[]",
        b"\xef\xbb\xbf{}",
        b'{"a": 1, "a": 2}',
        b"{" + b" " * (70 * 1024) + b"}",
        b"\xff",
    ],
)
def test_a_config_file_that_is_not_one_small_json_object_fails_closed(
    tmp_path: Path, raw: bytes
) -> None:
    with pytest.raises(ConfigError):
        read_config(_write(tmp_path, None, raw))


def test_a_missing_config_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        read_config(tmp_path / "absent.json")


class _PosixView:
    """``os`` as a POSIX system shows it, over the real one: the read path runs on any system."""

    name = "posix"

    def __init__(self, mode: int, uid: int = 1000) -> None:
        self._stat = _stat(mode, uid)

    def geteuid(self) -> int:
        return 1000

    def fstat(self, fd: int) -> Any:
        return self._stat

    def __getattr__(self, name: str) -> Any:
        return getattr(os, name)


def test_the_read_path_checks_what_it_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.controller import files

    path = tmp_path / "k_act"
    path.write_bytes(b"k" * 32 + b"\r\n")
    monkeypatch.setattr(files, "os", _PosixView(REG | 0o400))
    assert type(load_order_key(path)) is OrderKey
    with pytest.raises(FileTrustError, match="too_large"):
        read_private_file(path, 8)
    with pytest.raises(FileTrustError, match="unreadable"):
        read_private_file(tmp_path / "absent", 8)
    monkeypatch.setattr(files, "os", _PosixView(REG | 0o644))
    with pytest.raises(FileTrustError, match="readable_by_others"):
        load_order_key(path)
    monkeypatch.setattr(files, "os", _PosixView(REG | 0o400))
    short = tmp_path / "short"
    short.write_bytes(b"k" * 8)
    with pytest.raises(FileTrustError, match="bad_key"):
        load_order_key(short)


def test_a_url_field_must_be_text(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        EngineSettings.load(_write(tmp_path, {**ENGINE, "actuator_url": 80}))


@pytest.mark.parametrize(
    "image",
    [
        "bladerunner-pod-sensor:latest",
        "bladerunner-pod-sensor@sha256:" + "AB" * 32,
        "other@sha256:" + "ab" * 32,
        "docker.io/library/bladerunner-pod-sensor@sha256:" + "ab" * 32,
        7,
    ],
)
def test_the_sensor_image_is_the_sensor_by_digest(tmp_path: Path, image: object) -> None:
    """TASK-014 E7: the controller attaches only the sensor image, pinned by its digest."""
    assert (
        ControllerSettings.load(_write(tmp_path, CONTROLLER)).sensor_image
        == (CONTROLLER["sensor_image"])
    )
    with pytest.raises(ConfigError):
        ControllerSettings.load(_write(tmp_path, {**CONTROLLER, "sensor_image": image}))


@pytest.mark.parametrize(
    "image",
    [
        "bladerunner-pod-stopper@sha256:" + "a" * 64,
        "bladerunner-pod-stopper:latest",
        "bladerunner-pod-stopper@sha256:" + "A" * 64,
        "evil/bladerunner-pod-stopper@sha256:" + "a" * 64,
        "bladerunner-pod-stopper@sha256:" + "a" * 64 + "\n",
        "bladerunner-pod-sensor@sha256:" + "a" * 64,
    ],
)
def test_the_settings_and_the_verb_check_the_stopper_image_alike(image: str) -> None:
    """Lb9 review m3: the actuator's config and ``SuspendSettings`` keep their own check (defense
    in depth); they must accept and refuse the same images."""
    from bladerunner.controller import settings as settings_module
    from bladerunner.k8s import suspend

    assert settings_module._STOPPER_IMAGE.pattern == suspend._STOPPER_IMAGE.pattern
    try:
        settings_module._stopper_image(image, "stopper_image")
        by_settings = True
    except settings_module.ConfigError:
        by_settings = False
    try:
        suspend.SuspendSettings(stopper_image=image, ptrace_scope=1)
        by_verb = True
    except ValueError:
        by_verb = False
    assert by_settings == by_verb
