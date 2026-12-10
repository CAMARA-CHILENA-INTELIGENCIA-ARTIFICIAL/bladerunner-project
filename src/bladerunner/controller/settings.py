"""Skeleton (red)."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    pass


def read_config(path: Path) -> dict[str, object]:
    return {}


class _Stub:
    def __init__(self, **fields: Any) -> None:
        self.__dict__.update(fields)

    @classmethod
    def load(cls, path: Path) -> Any:
        return cls(
            cluster=None,
            engine_socket=None,
            signer_config=None,
            controller_uid=None,
            namespaces=None,
            listen_port=None,
        )


class ControllerSettings(_Stub):
    pass


class EngineSettings(_Stub):
    pass


class GranterSettings(_Stub):
    pass


class ActuatorSettings(_Stub):
    pass
