# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The configuration of each process of the deployment (ADR-014, C16).

Each main is given the path of one JSON file (``--config``), mounted from a ConfigMap; nothing is
read from the environment. A file is one JSON object in UTF-8 without a BOM, at most
``MAX_CONFIG_BYTES``, with no duplicate field, and it must hold exactly the fields of its
process: a missing, unknown or malformed field raises ``ConfigError`` and the process does not
start. The files hold paths and addresses, never a key: keys are read from their own mounted
files (``controller.files``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, ClassVar, Final, TypeVar
from urllib.parse import urlsplit

MAX_CONFIG_BYTES: Final = 64 * 1024
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_HOST: Final = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
_SENSOR_IMAGE: Final = re.compile(r"^bladerunner-pod-sensor@sha256:[0-9a-f]{64}$")
# The longest CCHIA passes the engine's configuration admits (ADR-017 items 4 and 5): the channel's
# deadlines (``controller.operator``, ``controller.ctl``) are sized from them.
MAX_BEFORE_DEADLINE_S: Final = 20.0
MAX_AFTER_DEADLINE_S: Final = 120.0

T = TypeVar("T", bound="_Settings")


class ConfigError(ValueError):
    """The configuration is missing or malformed: the process must not start."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ConfigError(f"duplicate field {key!r}")
        found[key] = value
    return found


def read_config(path: Path) -> dict[str, object]:
    """The JSON object in the file at ``path``, or ``ConfigError``."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read the config: {type(exc).__name__}") from None
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"the config is over {MAX_CONFIG_BYTES} bytes")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except ConfigError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise ConfigError("the config is not JSON in UTF-8 without a BOM") from None
    if type(value) is not dict:
        raise ConfigError("the config is not a JSON object")
    return value


def _absolute(value: object, name: str) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise ConfigError(f"{name} must be an absolute path")
    if not (value.startswith("/") or Path(value).is_absolute()):
        raise ConfigError(f"{name} must be an absolute path")
    return value


def _label(value: object, name: str) -> str:
    if type(value) is not str or not _LABEL.fullmatch(value):
        raise ConfigError(f"{name} must be a DNS label")
    return value


def _http_url(value: object, name: str) -> str:
    if type(value) is not str:
        raise ConfigError(f"{name} must be http://host:port")
    parts = urlsplit(value)
    if (
        parts.scheme != "http"
        or not parts.hostname
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username is not None
    ):
        raise ConfigError(f"{name} must be http://host:port")
    return value


def _uid(value: object, name: str) -> int:
    if type(value) is not int or not 0 < value < 2**31:
        raise ConfigError(f"{name} must be a non-root uid")
    return value


def _port(value: object, name: str) -> int:
    if type(value) is not int or not 0 < value < 65536:
        raise ConfigError(f"{name} must be a port")
    return value


def _host(value: object, name: str) -> str:
    if type(value) is not str or not _HOST.fullmatch(value):
        raise ConfigError(f"{name} must be a host address")
    return value


def _sensor_image(value: object, name: str) -> str:
    if type(value) is not str or not _SENSOR_IMAGE.fullmatch(value):
        raise ConfigError(f"{name} must be bladerunner-pod-sensor@sha256:<digest>")
    return value


def _namespaces(value: object, name: str) -> frozenset[str]:
    if type(value) is not list or not value:
        raise ConfigError(f"{name} must be a non-empty list of namespaces")
    return frozenset(_label(item, name) for item in value)


@dataclass(frozen=True)
class _Settings:
    _CHECKS: ClassVar[dict[str, Any]] = {}

    @classmethod
    def load(cls: type[T], path: Path) -> T:  # noqa: PYI019 - Self is Python 3.11
        """The settings in the file at ``path``, or ``ConfigError``."""
        body = read_config(path)
        names = {field.name for field in fields(cls)}
        if set(body) != names:
            missing, unknown = sorted(names - set(body)), sorted(set(body) - names)
            raise ConfigError(f"config fields: missing {missing}, unknown {unknown}")
        return cls(**{name: cls._CHECKS[name](body[name], name) for name in names})


@dataclass(frozen=True)
class ControllerSettings(_Settings):
    """``cluster`` is the name the resolver accepts in ``TargetRef.cluster`` (diseño §5).

    The controller container holds the ServiceAccount token and no key: nothing here names a
    key file. It serves ``control_socket`` (the operator's ``bladerunner-ctl``) and
    ``resolver_socket`` (the engine's target lookups, answered only to ``engine_uid``), and
    connects to the engine's ``engine_socket``. ``sensor_image`` is the pod sensor it attaches
    when a session opens (TASK-014 E7), by digest: the image the ``bladerunner-sensor-attach``
    admission policy admits (``scripts/build_images.py --write-policy`` writes both)."""

    cluster: str
    policy_dir: str
    control_socket: str
    engine_socket: str
    resolver_socket: str
    engine_uid: int
    sensor_image: str

    _CHECKS: ClassVar[dict[str, Any]] = {
        "cluster": _label,
        "policy_dir": _absolute,
        "control_socket": _absolute,
        "engine_socket": _absolute,
        "resolver_socket": _absolute,
        "engine_uid": _uid,
        "sensor_image": _sensor_image,
    }


@dataclass(frozen=True)
class EngineSettings(_Settings):
    """``signer_config`` is the immutable ConfigMap file (``bladerunner.config``);
    ``controller_uid`` the only peer the engine socket answers, and the only server the engine
    accepts on ``resolver_socket``. The sessions and their evidence (``evidence_dir``) live in
    the engine container (ADR-014 as amended on 2026-12-10)."""

    cluster: str
    evidence_dir: str
    resolver_socket: str
    policy_dir: str
    signer_config: str
    k_act_file: str
    k_grant_file: str
    actuator_url: str
    granter_url: str
    engine_socket: str
    controller_uid: int

    _CHECKS: ClassVar[dict[str, Any]] = {
        "cluster": _label,
        "evidence_dir": _absolute,
        "resolver_socket": _absolute,
        "policy_dir": _absolute,
        "signer_config": _absolute,
        "k_act_file": _absolute,
        "k_grant_file": _absolute,
        "actuator_url": _http_url,
        "granter_url": _http_url,
        "engine_socket": _absolute,
        "controller_uid": _uid,
    }


@dataclass(frozen=True)
class GranterSettings(_Settings):
    k_grant_file: str
    namespaces: frozenset[str]
    listen_host: str
    listen_port: int

    _CHECKS: ClassVar[dict[str, Any]] = {
        "k_grant_file": _absolute,
        "namespaces": _namespaces,
        "listen_host": _host,
        "listen_port": _port,
    }


@dataclass(frozen=True)
class ActuatorSettings(_Settings):
    k_act_file: str
    listen_host: str
    listen_port: int

    _CHECKS: ClassVar[dict[str, Any]] = {
        "k_act_file": _absolute,
        "listen_host": _host,
        "listen_port": _port,
    }
