# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A fake Kubernetes API server over TLS, and a client spy, for the unit tests of ``bladerunner.k8s``."""

from __future__ import annotations

import http.server
import json
import re
import ssl
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bladerunner.k8s.client import NotFound
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    NARROW,
    OrderIsolation,
    OrderObject,
    OrderScope,
    OrderTarget,
)
from tests.tls_fakes import TlsFiles, make_tls

_NAMED = re.compile(r"/namespaces/[^/]+/[^/]+/[^/]+$")  # one object, not a collection


def act_parts(target: OrderTarget, action: str = "") -> dict[str, Any]:
    """The ``scope`` and ``isolation`` of an actuator order on a pod with no owner; none of them
    for a ``cancel``."""
    if action == CANCEL_ACTION:
        return {}
    scope = OrderScope(pod=OrderObject(target.name, target.uid))
    return {"scope": scope, "isolation": OrderIsolation(NARROW)}


@dataclass
class Seen:
    """One request the fake API received."""

    method: str
    path: str
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Reply:
    status: int = 200
    body: bytes = b"{}"
    headers: Mapping[str, str] = field(default_factory=dict)
    chunked: bool = False
    hang: threading.Event | None = None  # wait for it before answering


def reply_json(value: object, status: int = 200) -> Reply:
    return Reply(status, json.dumps(value).encode())


class FakeApi:
    """Answers each request with ``answer(seen)`` (200 ``{}`` by default) and records it."""

    def __init__(self, tls: TlsFiles) -> None:
        self.tls = tls
        self.requests: list[Seen] = []
        self.answer: Callable[[Seen], Reply] = lambda seen: Reply()
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                seen = Seen(self.command, self.path, dict(self.headers), self.rfile.read(size))
                api.requests.append(seen)
                reply = api.answer(seen)
                if reply.hang is not None:
                    reply.hang.wait(10)
                self.send_response(reply.status)
                for name, value in reply.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                if reply.chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for start in range(0, len(reply.body), 4096):
                        part = reply.body[start : start + 4096]
                        self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    return
                self.send_header("Content-Length", str(len(reply.body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(reply.body)

            do_GET = do_POST = do_PATCH = do_DELETE = do_PUT = _handle

            def log_message(self, format: str, *args: Any) -> None:
                pass

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                pass  # a client that refuses the certificate is expected in some tests

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls.cert, tls.key)
        self._server = Server(("127.0.0.1", 0), Handler)
        self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@contextmanager
def fake_api(folder: Path, *, ip: bool = True) -> Iterator[FakeApi]:
    api = FakeApi(make_tls(folder / "tls", ip=ip))
    try:
        yield api
    finally:
        api.close()


class ContainSpy:
    """Stands for the ``KubeClient`` of the actuator, with the objects of one order's scope.

    ``calls`` holds the writes (``PATCH``) only; ``trace`` holds every call. A GET answers from
    ``objects`` by path (404 if it is not there); by default, one pod with no owner. The access
    review answers ``review``, allowed by default. ``errors`` answers a write by its path. An
    answer that is an exception is raised."""

    def __init__(
        self,
        errors: Mapping[str, object] | None = None,
        *,
        objects: Mapping[str, object] | None = None,
        review: object = None,
        pod: tuple[str, str, str] = ("agents", "agent-0", "0b5e7f9a-1111-4222-8333-944455556666"),
    ) -> None:
        namespace, name, uid = pod
        path = f"/api/v1/namespaces/{namespace}/pods/{name}"
        self.calls: list[tuple[str, str, Any]] = []
        self.trace: list[tuple[str, str, Any]] = []
        self.errors = dict(errors or {})
        self.objects: dict[str, object] = dict(
            {path: {"metadata": {"name": name, "uid": uid}}} if objects is None else objects
        )
        self.review = {"status": {"allowed": True}} if review is None else review

    def record(self, method: str, path: str, body: Any) -> None:
        self.trace.append((method, path, body))

    @staticmethod
    def _give(answer: object) -> dict[str, Any]:
        if isinstance(answer, BaseException):
            raise answer
        assert isinstance(answer, dict)
        return answer

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        self.record("GET", path, query)
        if path not in self.objects:
            raise NotFound(404, "GET")
        return self._give(self.objects[path])

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        """The access review answers ``review``; a create of a Calico network policy is a write:
        ``errors`` answers it by the collection's path, else the object is stored under its name
        (with the ``tier: default`` the CRD adds) and returned."""
        self.record("POST", path, obj)
        if path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
            return self._give(self.review)
        assert path.endswith("/networkpolicies"), path
        self.calls.append(("POST", path, obj))
        if path in self.errors:
            return self._give(self.errors[path])
        metadata = obj["metadata"]
        assert isinstance(metadata, dict)
        stored = json.loads(json.dumps(obj))
        stored["spec"]["tier"] = "default"
        self.objects[f"{path}/{metadata['name']}"] = stored
        return dict(stored)

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        self.record("PATCH", path, ops)
        return self._give(self.errors.get(path, {}))


class SpyClient:
    """Stands for ``KubeClient``: records each call and answers from ``answers`` by path.

    A path not in ``answers`` gets ``{}`` (a GET of a role list, an empty list), except a GET of
    one named object, which raises ``NotFound`` as the API's 404 does; an answer that is an
    exception is raised. A key ``"<METHOD> <path>"`` answers that method only, before ``<path>``.
    """

    def __init__(self, answers: Mapping[str, object] | None = None) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.answers: dict[str, object] = dict(answers or {})

    def _answer(self, method: str, path: str, body: Any) -> dict[str, Any]:
        self.calls.append((method, path, body))
        # A role list nobody set up is empty: the granter and the reaper read the session Roles
        # (E5) wherever they read the session bindings.
        empty = {"items": []} if method == "GET" and path.endswith("/roles") else {}
        key = f"{method} {path}" if f"{method} {path}" in self.answers else path
        if key not in self.answers and method == "GET" and _NAMED.search(path):
            raise NotFound(404, method)  # the real client: an object that is not there
        answer = self.answers.get(key, empty)
        if isinstance(answer, BaseException):
            raise answer
        assert isinstance(answer, dict)
        return answer

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        return self._answer("GET", path, query)

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        return self._answer("POST", path, obj)

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        return self._answer("PATCH", path, ops)

    def merge_patch(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]:
        return self._answer("MERGE", path, obj)

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]:
        return self._answer("DELETE", path, {"uid": uid, "propagation": propagation})
