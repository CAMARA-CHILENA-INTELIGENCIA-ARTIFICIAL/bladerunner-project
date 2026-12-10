"""Skeleton (red)."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class FileTrustError(ValueError):
    pass


def trust_problem(stat: Any, euid: int) -> str | None:
    return "unchecked"


def read_private_file(path: Path, max_bytes: int) -> bytes:
    return b""


def load_order_key(path: Path) -> Any:
    return None
