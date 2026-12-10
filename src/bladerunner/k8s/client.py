# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the minimal Kubernetes API client (C11): not implemented yet."""

from __future__ import annotations

import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_RESPONSE_BYTES = 0
SERVICE_ACCOUNT_DIR = Path("/")


class KubeError(Exception):
    pass


class TokenUnavailable(KubeError):
    pass


class TlsError(KubeError):
    pass


class TransportError(KubeError):
    pass


class ResponseTooLarge(KubeError):
    pass


class MalformedResponse(KubeError):
    pass


class ApiError(KubeError):
    def __init__(self, status: int, method: str) -> None:
        super().__init__(status)
        self.status = status


class Unauthorized(ApiError):
    pass


class Forbidden(ApiError):
    pass


class NotFound(ApiError):
    pass


class Conflict(ApiError):
    pass


class Unprocessable(ApiError):
    pass


@dataclass(frozen=True)
class ApiConfig:
    server: str
    ca_file: Path
    token_file: Path
    timeout_s: float = 10.0
    max_response_bytes: int = 1

    @classmethod
    def in_cluster(cls, env: Mapping[str, str], root: Path = SERVICE_ACCOUNT_DIR) -> ApiConfig:
        return cls("", root, root)


class KubeClient:
    def __init__(self, config: ApiConfig) -> None:
        self._config = config
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._context.check_hostname = False
        self._context.verify_mode = ssl.CERT_NONE

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        return {}

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        return {}

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        return {}

    def merge_patch(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        return {}

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]:
        return {}
