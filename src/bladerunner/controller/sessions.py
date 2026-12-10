"""Skeleton (red)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any


class SessionLimit(Exception):
    pass


def redacted_evidence(root: Path, clock: Any = None) -> Callable[[Any], Any]:
    return lambda info: SimpleNamespace(_worker=None, stop_redaction=lambda: None)


class _Session(SimpleNamespace):
    def apply(self, *args: Any, **kwargs: Any) -> None:
        return None


class SessionRegistry:
    def __init__(self, **options: Any) -> None:
        pass

    def open(self, **options: Any) -> Any:
        info = SimpleNamespace(mode=None, scope=SimpleNamespace(cluster=None), session_id="x")
        return _Session(_recorder=None, info=info, state=None)

    def get(self, session_id: str) -> Any:
        return None

    def summary(self) -> list[dict[str, str]]:
        return [{}]
