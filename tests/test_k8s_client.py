# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The minimal Kubernetes API client (C11): TLS always verified, the token read on every request,
response bodies capped, and the statuses that matter mapped to typed errors."""

from __future__ import annotations

import inspect
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from bladerunner.k8s import client as k8s
from bladerunner.k8s.client import (
    MAX_RESPONSE_BYTES,
    ApiConfig,
    ApiError,
    Conflict,
    Forbidden,
    KubeClient,
    KubeError,
    MalformedResponse,
    NotFound,
    ResponseTooLarge,
    TlsError,
    TokenUnavailable,
    TransportError,
    Unauthorized,
    Unprocessable,
)
from tests.k8s_fakes import FakeApi, Reply, Seen, fake_api, reply_json
from tests.tls_fakes import make_tls

TOKEN = "token-a.part-1"  # an opaque test string, not a credential


@pytest.fixture
def api(tmp_path: Path) -> Iterator[FakeApi]:
    with fake_api(tmp_path) as server:
        yield server


def _client(api: FakeApi, tmp_path: Path, **options: object) -> tuple[KubeClient, Path]:
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n", encoding="ascii")
    config = ApiConfig(server=api.url, ca_file=api.tls.ca, token_file=token, **options)  # type: ignore[arg-type]
    return KubeClient(config), token


def _only(requests: list[Seen]) -> Seen:
    assert len(requests) == 1, requests
    return requests[0]


# --- requests -------------------------------------------------------------------------------


def test_get_sends_the_token_and_returns_the_object(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: reply_json({"kind": "Pod", "metadata": {"uid": "u-1"}})
    client, _ = _client(api, tmp_path)
    got = client.get("/api/v1/namespaces/agents/pods/p", query={"limit": "1"})
    assert got == {"kind": "Pod", "metadata": {"uid": "u-1"}}
    seen = _only(api.requests)
    assert seen.method == "GET"
    assert seen.path == "/api/v1/namespaces/agents/pods/p?limit=1"
    assert seen.headers["Authorization"] == f"Bearer {TOKEN}"
    assert seen.headers["Accept"] == "application/json"


def test_create_posts_json(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: reply_json({"created": True}, 201)
    client, _ = _client(api, tmp_path)
    assert client.create("/apis/x/v1/things", {"a": 1}) == {"created": True}
    seen = _only(api.requests)
    assert (seen.method, seen.headers["Content-Type"]) == ("POST", "application/json")
    assert seen.json() == {"a": 1}


def test_patch_sends_a_json_patch(api: FakeApi, tmp_path: Path) -> None:
    client, _ = _client(api, tmp_path)
    ops = [{"op": "test", "path": "/metadata/uid", "value": "u-1"}]
    client.patch("/api/v1/namespaces/a/pods/p", ops)
    seen = _only(api.requests)
    assert seen.method == "PATCH"
    assert seen.headers["Content-Type"] == "application/json-patch+json"
    assert seen.json() == ops


def test_merge_patch_sends_a_merge_patch(api: FakeApi, tmp_path: Path) -> None:
    client, _ = _client(api, tmp_path)
    client.merge_patch("/api/v1/namespaces/a/pods/p", {"metadata": {"labels": {"a": "b"}}})
    seen = _only(api.requests)
    assert seen.headers["Content-Type"] == "application/merge-patch+json"


def test_delete_sends_delete_options_with_the_uid_precondition(
    api: FakeApi, tmp_path: Path
) -> None:
    client, _ = _client(api, tmp_path)
    client.delete("/api/v1/namespaces/a/pods/p", uid="u-1", propagation="Foreground")
    client.delete("/api/v1/namespaces/a/pods/q")
    assert len(api.requests) == 2
    first, second = api.requests
    assert first.method == "DELETE"
    assert first.headers["Content-Type"] == "application/json"
    assert first.json() == {
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "preconditions": {"uid": "u-1"},
        "propagationPolicy": "Foreground",
    }
    assert second.json() == {"apiVersion": "v1", "kind": "DeleteOptions"}


@pytest.mark.parametrize(
    "path",
    ["api/v1/pods", "/api/v1/pods?x=1", "/api/v1/pods#f", "/api/v1/p ods", "/api/\r\nX: y", ""],
)
def test_a_malformed_path_is_refused_before_any_request(
    api: FakeApi, tmp_path: Path, path: str
) -> None:
    client, _ = _client(api, tmp_path)
    with pytest.raises(ValueError):
        client.get(path)
    assert api.requests == []


# --- TLS ------------------------------------------------------------------------------------


def test_a_server_signed_by_another_ca_is_refused(api: FakeApi, tmp_path: Path) -> None:
    other = make_tls(tmp_path / "other", "another test CA")
    token = tmp_path / "token"
    token.write_text(TOKEN, encoding="ascii")
    client = KubeClient(ApiConfig(server=api.url, ca_file=other.ca, token_file=token))
    with pytest.raises(TlsError):
        client.get("/api/v1/pods")
    assert api.requests == []


def test_the_server_name_is_checked(tmp_path: Path) -> None:
    # This certificate names localhost only, and the client connects to 127.0.0.1.
    token = tmp_path / "token"
    token.write_text(TOKEN, encoding="ascii")
    with fake_api(tmp_path, ip=False) as named:
        client = KubeClient(ApiConfig(server=named.url, ca_file=named.tls.ca, token_file=token))
        with pytest.raises(TlsError):
            client.get("/api/v1/pods")
        assert named.requests == []


def test_verification_cannot_be_turned_off(api: FakeApi, tmp_path: Path) -> None:
    client, _ = _client(api, tmp_path)
    context = client._context
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    fields = set(inspect.signature(ApiConfig).parameters)
    assert fields == {"server", "ca_file", "token_file", "timeout_s", "max_response_bytes"}


@pytest.mark.parametrize(
    "server",
    [
        "http://127.0.0.1:6443",
        "https://127.0.0.1:6443/prefix",
        "https://user@127.0.0.1:6443",
        "https://127.0.0.1:6443?x=1",
        "https://",
        "ftp://h",
    ],
)
def test_only_a_plain_https_server_url_is_accepted(tmp_path: Path, server: str) -> None:
    with pytest.raises(ValueError):
        ApiConfig(server=server, ca_file=tmp_path / "ca", token_file=tmp_path / "t")


def test_a_missing_ca_file_fails_at_construction(tmp_path: Path) -> None:
    config = ApiConfig(
        server="https://127.0.0.1:6443", ca_file=tmp_path / "nope", token_file=tmp_path / "t"
    )
    with pytest.raises(KubeError):
        KubeClient(config)


# --- the token ------------------------------------------------------------------------------


def test_the_token_is_read_again_on_every_request(api: FakeApi, tmp_path: Path) -> None:
    client, token = _client(api, tmp_path)
    client.get("/api/v1/pods")
    token.write_text("token-b.rotated", encoding="ascii")
    client.get("/api/v1/pods")
    assert [seen.headers["Authorization"] for seen in api.requests] == [
        f"Bearer {TOKEN}",
        "Bearer token-b.rotated",
    ]


@pytest.mark.parametrize("content", [b"", b"  \n", b"bad token", b"t\xffx", b"x" * 70_000])
def test_an_unusable_token_sends_nothing(api: FakeApi, tmp_path: Path, content: bytes) -> None:
    client, token = _client(api, tmp_path)
    token.write_bytes(content)
    with pytest.raises(TokenUnavailable):
        client.get("/api/v1/pods")
    assert api.requests == []


def test_a_missing_token_file_sends_nothing(api: FakeApi, tmp_path: Path) -> None:
    client, token = _client(api, tmp_path)
    token.unlink()
    with pytest.raises(TokenUnavailable):
        client.get("/api/v1/pods")
    assert api.requests == []


# --- responses ------------------------------------------------------------------------------


def test_the_default_body_cap_is_four_mebibytes() -> None:
    assert MAX_RESPONSE_BYTES == 4 * 1024 * 1024
    assert inspect.signature(ApiConfig).parameters["max_response_bytes"].default == (
        MAX_RESPONSE_BYTES
    )


def test_a_declared_length_over_the_cap_is_refused(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: Reply(body=b'{"a": "' + b"x" * 2000 + b'"}')
    client, _ = _client(api, tmp_path, max_response_bytes=1000)
    with pytest.raises(ResponseTooLarge):
        client.get("/api/v1/pods")


def test_a_chunked_body_over_the_cap_is_refused(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: Reply(body=b'{"a": "' + b"x" * 20_000 + b'"}', chunked=True)
    client, _ = _client(api, tmp_path, max_response_bytes=10_000)
    with pytest.raises(ResponseTooLarge):
        client.get("/api/v1/pods")


def test_a_body_at_the_cap_is_read(api: FakeApi, tmp_path: Path) -> None:
    body = b'{"a": "' + b"x" * 990 + b'"}'
    api.answer = lambda seen: Reply(body=body, chunked=True)
    client, _ = _client(api, tmp_path, max_response_bytes=len(body))
    assert client.get("/api/v1/pods") == {"a": "x" * 990}


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, Unauthorized),
        (403, Forbidden),
        (404, NotFound),
        (409, Conflict),
        (422, Unprocessable),
    ],
)
def test_statuses_map_to_typed_errors(
    api: FakeApi, tmp_path: Path, status: int, error: type[ApiError]
) -> None:
    api.answer = lambda seen: reply_json({"message": "secret-ish text"}, status)
    client, _ = _client(api, tmp_path)
    with pytest.raises(error) as caught:
        client.get("/api/v1/pods")
    assert caught.value.status == status
    assert "secret-ish" not in str(caught.value)  # the body is never in the message


def test_another_error_status_is_an_api_error(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: reply_json({}, 500)
    client, _ = _client(api, tmp_path)
    with pytest.raises(ApiError) as caught:
        client.get("/api/v1/pods")
    assert type(caught.value) is ApiError
    assert caught.value.status == 500


@pytest.mark.parametrize("body", [b"not json", b"[1, 2]", b'"text"', b"\xff\xfe"])
def test_a_body_that_is_not_a_json_object_is_malformed(
    api: FakeApi, tmp_path: Path, body: bytes
) -> None:
    api.answer = lambda seen: Reply(body=body)
    client, _ = _client(api, tmp_path)
    with pytest.raises(MalformedResponse):
        client.get("/api/v1/pods")


def test_a_server_that_does_not_answer_times_out(api: FakeApi, tmp_path: Path) -> None:
    release = threading.Event()
    api.answer = lambda seen: Reply(hang=release)
    client, _ = _client(api, tmp_path, timeout_s=0.5)
    start = time.monotonic()
    try:
        with pytest.raises(TransportError):
            client.get("/api/v1/pods")
    finally:
        release.set()
    assert time.monotonic() - start < 5


def test_a_connection_closed_before_tls_is_a_transport_error(tmp_path: Path) -> None:
    tls = make_tls(tmp_path / "tls")
    token = tmp_path / "token"
    token.write_text(TOKEN, encoding="ascii")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]

        def close_at_once() -> None:
            conn, _ = listener.accept()
            conn.close()

        closer = threading.Thread(target=close_at_once, daemon=True)
        closer.start()
        client = KubeClient(
            ApiConfig(server=f"https://127.0.0.1:{port}", ca_file=tls.ca, token_file=token)
        )
        with pytest.raises(TransportError):
            client.get("/api/v1/pods")
        closer.join(5)


@pytest.mark.parametrize(
    "options", [{"timeout_s": 0}, {"max_response_bytes": 0}, {"max_response_bytes": True}]
)
def test_limits_must_be_positive(tmp_path: Path, options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ApiConfig(
            server="https://127.0.0.1:6443",
            ca_file=tmp_path / "ca",
            token_file=tmp_path / "t",
            **options,  # type: ignore[arg-type]
        )


# --- in-cluster configuration ---------------------------------------------------------------


def test_in_cluster_reads_the_service_host_and_the_mounted_files(tmp_path: Path) -> None:
    (tmp_path / "token").write_text(TOKEN, encoding="ascii")
    (tmp_path / "ca.crt").write_text("x", encoding="ascii")
    env = {"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443"}
    config = ApiConfig.in_cluster(env, root=tmp_path)
    assert config.server == "https://10.96.0.1:443"
    assert config.token_file == tmp_path / "token"
    assert config.ca_file == tmp_path / "ca.crt"
    six = ApiConfig.in_cluster({**env, "KUBERNETES_SERVICE_HOST": "fd00::1"}, root=tmp_path)
    assert six.server == "https://[fd00::1]:443"
    assert k8s.SERVICE_ACCOUNT_DIR == Path("/var/run/secrets/kubernetes.io/serviceaccount")


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"KUBERNETES_SERVICE_HOST": "10.96.0.1"},
        {"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "x"},
        {"KUBERNETES_SERVICE_HOST": "a/b", "KUBERNETES_SERVICE_PORT": "443"},
    ],
)
def test_in_cluster_without_a_usable_service_host_fails(
    tmp_path: Path, env: dict[str, str]
) -> None:
    with pytest.raises(KubeError):
        ApiConfig.in_cluster(env, root=tmp_path)
