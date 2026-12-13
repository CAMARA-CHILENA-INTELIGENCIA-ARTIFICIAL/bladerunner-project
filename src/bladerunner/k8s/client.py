# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A minimal Kubernetes API client on ``http.client`` and ``ssl`` (ADR-014, D10).

No new runtime dependency: the ``kubernetes`` package would bring seven. What it does:

* **TLS is always verified**, against the CA file given (the ServiceAccount's ``ca.crt`` in the
  cluster), with the host name checked and TLS 1.2 at least. Nothing turns it off: ``ApiConfig``
  has no such field and the server must be a plain ``https://host:port``.
* **The token is read again on every request**, so a projected token that the kubelet rotates is
  picked up. A missing, empty, oversized or malformed token sends nothing (``TokenUnavailable``).
* **Response bodies are capped** at ``max_response_bytes`` (``MAX_RESPONSE_BYTES``, 4 MiB, by
  default), declared or chunked (``ResponseTooLarge``). A body must be one JSON object.
* **Statuses are typed:** 401 ``Unauthorized``, 403 ``Forbidden``, 404 ``NotFound``, 409
  ``Conflict``, 422 ``Unprocessable``; any other non-2xx is an ``ApiError``. The body of an error
  is never put in the message.

Verbs: ``get`` (which also lists), ``create``, ``patch`` (JSON patch), ``merge_patch`` and
``delete`` with ``DeleteOptions`` (``preconditions.uid``, ``propagationPolicy``), and
``stream_lines`` for a followed pod log (TASK-014, E4): each line is bounded, never the whole body.
A bounded watch is left for when a caller needs it. One connection per request: simple, and the token is read
fresh anyway.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import ssl
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlencode, urlsplit

MAX_RESPONSE_BYTES: Final = 4 * 1024 * 1024
MAX_TOKEN_BYTES: Final = 64 * 1024
DEFAULT_TIMEOUT_S: Final = 10.0
SERVICE_ACCOUNT_DIR: Final = Path("/var/run/secrets/kubernetes.io/serviceaccount")

# What a bearer token may hold (RFC 6750 b64token): a JWT fits.
_TOKEN: Final = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
# A request path: absolute, no query or fragment, no spaces or control characters.
_PATH: Final = re.compile(r"^/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*$")
_HOST: Final = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_OK: Final = frozenset({200, 201, 202})


class KubeError(Exception):
    """Any failure of a request. Messages never hold a response body."""


class TokenUnavailable(KubeError):
    """The token file is missing, empty, too large or malformed: nothing was sent."""


class TlsError(KubeError):
    """The server's certificate did not verify against the CA: nothing was sent."""


class TransportError(KubeError):
    """The connection failed or timed out."""


class ResponseTooLarge(KubeError):
    """The response body is over the cap."""


class MalformedResponse(KubeError):
    """The response body is not one JSON object."""


class ApiError(KubeError):
    """The API answered with a status that is not a success."""

    def __init__(self, status: int, method: str) -> None:
        super().__init__(f"{method} answered {status}")
        self.status = status


class Unauthorized(ApiError):
    """401."""


class Forbidden(ApiError):
    """403."""


class NotFound(ApiError):
    """404."""


class Conflict(ApiError):
    """409: among others, a failed ``preconditions.uid`` or JSON patch ``test``."""


class Unprocessable(ApiError):
    """422: among others, a failed JSON patch ``test`` operation."""


_ERRORS: Final[Mapping[int, type[ApiError]]] = {
    401: Unauthorized,
    403: Forbidden,
    404: NotFound,
    409: Conflict,
    422: Unprocessable,
}


def _split_server(server: str) -> tuple[str, int]:
    """``(host, port)`` of a plain ``https://host:port`` URL, or ``ValueError``."""
    parts = urlsplit(server)
    if (
        parts.scheme != "https"
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username is not None
        or parts.password is not None
        or not parts.hostname
    ):
        raise ValueError("server must be https://host:port")
    return parts.hostname, parts.port or 443


@dataclass(frozen=True)
class ApiConfig:
    """Where the API server is and how to trust it. TLS verification is not optional."""

    server: str
    ca_file: Path
    token_file: Path
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_response_bytes: int = MAX_RESPONSE_BYTES

    def __post_init__(self) -> None:
        _split_server(self.server)
        if not self.timeout_s > 0:
            raise ValueError("timeout_s must be positive")
        if type(self.max_response_bytes) is not int or self.max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")

    @classmethod
    def in_cluster(cls, env: Mapping[str, str], root: Path = SERVICE_ACCOUNT_DIR) -> ApiConfig:
        """The configuration of a pod: the service host and port from ``env``, the token and the
        CA from the mounted ServiceAccount folder ``root``."""
        host = env.get("KUBERNETES_SERVICE_HOST", "")
        port = env.get("KUBERNETES_SERVICE_PORT", "")
        if not port.isdecimal() or not 0 < int(port) < 65536:
            raise KubeError("KUBERNETES_SERVICE_PORT is missing or not a port")
        try:
            shown = f"[{ipaddress.IPv6Address(host)}]"
        except ValueError:
            if not _HOST.fullmatch(host):
                raise KubeError("KUBERNETES_SERVICE_HOST is missing or not a host") from None
            shown = host
        return cls(f"https://{shown}:{int(port)}", root / "ca.crt", root / "token")


class KubeClient:
    """Requests to one API server, each with the current token, over verified TLS."""

    def __init__(self, config: ApiConfig) -> None:
        self._config = config
        self._host, self._port = _split_server(config.server)
        try:
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=config.ca_file)
        except (OSError, ssl.SSLError) as exc:
            raise KubeError("cannot load the CA file") from exc
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        self._context = context

    # --- verbs ---

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        """GET an object, or a list."""
        return self._request("GET", path, query=query)

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        """POST a new object to its collection."""
        return self._request("POST", path, body=obj, content_type="application/json")

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        """PATCH with a JSON patch (RFC 6902)."""
        return self._request("PATCH", path, body=ops, content_type="application/json-patch+json")

    def merge_patch(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        """PATCH with a JSON merge patch (RFC 7386)."""
        return self._request("PATCH", path, body=obj, content_type="application/merge-patch+json")

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]:
        """DELETE with ``DeleteOptions``: ``uid`` becomes ``preconditions.uid``."""
        options: dict[str, object] = {"apiVersion": "v1", "kind": "DeleteOptions"}
        if uid is not None:
            options["preconditions"] = {"uid": uid}
        if propagation is not None:
            options["propagationPolicy"] = propagation
        return self._request("DELETE", path, body=options, content_type="application/json")

    def stream_lines(
        self,
        path: str,
        query: Mapping[str, str] | None,
        max_line_bytes: int,
        *,
        read_timeout_s: float | None = None,
    ) -> Iterator[bytes | None]:
        """GET a text stream (a followed pod log) line by line, each without its newline, or None
        for a line whose bytes and newline are over ``max_line_bytes`` (its rest is skipped). The
        last line may lack its newline. Statuses and transport errors raise as for ``get``. The
        connection is made within the config's ``timeout_s``; then the answer and each read wait at
        most ``read_timeout_s`` (a followed log can be quiet for longer), the config's by default."""
        if type(max_line_bytes) is not int or max_line_bytes <= 0:
            raise ValueError("max_line_bytes must be a positive integer")
        if read_timeout_s is not None and (
            type(read_timeout_s) not in (int, float) or not 0 < read_timeout_s < float("inf")
        ):
            raise ValueError("read_timeout_s must be a positive number of seconds")
        if type(path) is not str or not _PATH.fullmatch(path):
            raise ValueError("path must be an absolute API path without a query")
        target = path + ("?" + urlencode(sorted(query.items())) if query else "")
        headers = {"Authorization": f"Bearer {self._token()}", "User-Agent": "bladerunner"}
        connection = http.client.HTTPSConnection(
            self._host, self._port, context=self._context, timeout=self._config.timeout_s
        )
        try:
            try:
                connection.connect()
                if read_timeout_s is not None and connection.sock is not None:
                    connection.sock.settimeout(read_timeout_s)
                connection.request("GET", target, headers=headers)
                response = connection.getresponse()
            except ssl.SSLCertVerificationError as exc:
                raise TlsError("the server certificate did not verify") from exc
            except (OSError, http.client.HTTPException) as exc:
                raise TransportError(f"GET failed: {type(exc).__name__}") from exc
            if response.status not in _OK:
                raise _ERRORS.get(response.status, ApiError)(response.status, "GET")
            skipping = False
            while True:
                try:
                    chunk = response.readline(max_line_bytes + 1)
                except (OSError, http.client.HTTPException) as exc:
                    raise TransportError(f"GET failed: {type(exc).__name__}") from exc
                if not chunk:
                    return
                ended = chunk.endswith(b"\n")
                if skipping:
                    skipping = not ended
                elif len(chunk) > max_line_bytes:
                    skipping = not ended
                    yield None
                else:
                    yield chunk[:-1] if ended else chunk
        finally:
            connection.close()

    # --- one request ---

    def _token(self) -> str:
        try:
            with open(self._config.token_file, "rb") as file:
                raw = file.read(MAX_TOKEN_BYTES + 1)
        except OSError as exc:
            raise TokenUnavailable("cannot read the token file") from exc
        if len(raw) > MAX_TOKEN_BYTES:
            raise TokenUnavailable("the token file is too large")
        try:
            token = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            raise TokenUnavailable("the token is not ASCII") from None
        if not _TOKEN.fullmatch(token):
            raise TokenUnavailable("the token is empty or malformed")
        return token

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        body: object = None,
        content_type: str | None = None,
    ) -> dict[str, Any]:
        if type(path) is not str or not _PATH.fullmatch(path):
            raise ValueError("path must be an absolute API path without a query")
        target = path + ("?" + urlencode(sorted(query.items())) if query else "")
        headers = {
            "Authorization": f"Bearer {self._token()}",
            "Accept": "application/json",
            "User-Agent": "bladerunner",
        }
        data = None
        if body is not None and content_type is not None:
            data = json.dumps(body, separators=(",", ":")).encode()
            headers["Content-Type"] = content_type
        connection = http.client.HTTPSConnection(
            self._host, self._port, context=self._context, timeout=self._config.timeout_s
        )
        try:
            connection.request(method, target, body=data, headers=headers)
            response = connection.getresponse()
            status = response.status
            raw = self._read(response)
        except ssl.SSLCertVerificationError as exc:
            raise TlsError("the server certificate did not verify") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"{method} failed: {type(exc).__name__}") from exc
        finally:
            connection.close()
        if status not in _OK:
            raise _ERRORS.get(status, ApiError)(status, method)
        try:
            value = json.loads(raw)
        except ValueError:
            raise MalformedResponse("the body is not JSON") from None
        if type(value) is not dict:
            raise MalformedResponse("the body is not a JSON object")
        return value

    def _read(self, response: http.client.HTTPResponse) -> bytes:
        cap = self._config.max_response_bytes
        declared = response.getheader("Content-Length")
        if declared is not None and declared.isdecimal() and int(declared) > cap:
            raise ResponseTooLarge(f"the body is over {cap} bytes")
        raw = response.read(cap + 1)
        if len(raw) > cap:
            raise ResponseTooLarge(f"the body is over {cap} bytes")
        return raw
