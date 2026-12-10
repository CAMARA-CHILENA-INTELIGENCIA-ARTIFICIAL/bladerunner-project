# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the Kubernetes TargetResolver (C12): not implemented yet."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from bladerunner.hunt.proposals import TargetRef

KINDS: Mapping[str, tuple[str, str, str]] = {}


class _Reader(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...


def object_path(kind: str, namespace: str, name: str) -> str:
    return ""


class KubeTargetResolver:
    def __init__(self, client: _Reader, *, cluster: str, namespaces: frozenset[str]) -> None:
        self._client = client

    def current_uid(self, target: TargetRef) -> str | None:
        self._client.get("/")
        return ""
