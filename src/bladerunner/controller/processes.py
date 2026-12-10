"""Skeleton (red)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from bladerunner.config import start_signer
from bladerunner.policy.loader import load_policy

__all__ = ["load_policy", "start_signer"]


class _Runtime:
    signer = None
    cancel_sender = None
    handlers: dict[str, Any] = {"ping": lambda args: None, "sessions": lambda args: None}
    resolver = SimpleNamespace(current_uid=lambda target: "x")
    registry = SimpleNamespace(summary=lambda: None)

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None


def build_engine(settings: Any, **options: Any) -> Any:
    return _Runtime()


def build_controller(settings: Any, **options: Any) -> Any:
    return _Runtime()


def build_granter(settings: Any, **options: Any) -> Any:
    return _Runtime()


def build_actuator(settings: Any, **options: Any) -> Any:
    return _Runtime()


def run(runtime: Any, **options: Any) -> int:
    return 0


def controller_main(argv: Any = None) -> int:
    return 0


def engine_main(argv: Any = None) -> int:
    return 0


def granter_main(argv: Any = None) -> int:
    return 0


def actuator_main(argv: Any = None) -> int:
    return 0
