# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""On kind-bladerunner: with every general handler of the granter's receiver held by peers that
never send their order, a signed ``revoke`` is still carried out."""

from __future__ import annotations

import http.client
import json
import secrets
import socket
import time
from urllib.parse import urlsplit

import pytest

from bladerunner.k8s.receiver import MAX_HANDLERS, ORDERS_PATH, READ_DEADLINE_S
from bladerunner.policy.capability import KIND_GRANT, OrderKey, OrderTarget, new_order, sign_order
from bladerunner.policy.remote import post_grant_envelope
from tests.integration.cluster import AGENTS, Cluster

pytestmark = pytest.mark.integration


def _stalled(host: str, port: int) -> socket.socket:
    """A peer that declares a body and never sends it: it holds a handler until its deadline."""
    peer = socket.create_connection((host, port), timeout=5)
    peer.sendall(f"POST {ORDERS_PATH} HTTP/1.1\r\nHost: g\r\nContent-Length: 10\r\n\r\n".encode())
    return peer


def _probe(host: str, port: int) -> int | None:
    """The status of an unsigned order that is not a revoke: 200 (refused by its MAC) on a general
    handler, 503 on a reserved one, None if the connection was closed."""
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request("POST", ORDERS_PATH, body=json.dumps({"order": {"action": "x"}}))
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def test_the_granter_serves_a_revoke_while_its_handlers_are_flooded(cluster: Cluster) -> None:
    key = OrderKey(cluster.secret("bladerunner-k-grant", "k_grant").rstrip(b"\r\n"))
    peers: list[socket.socket] = []
    with cluster.port_forward("deploy/bladerunner-granter", 8080) as url:
        parts = urlsplit(url)
        host, port = str(parts.hostname), int(parts.port or 0)
        assert _probe(host, port) == 200  # free: a general handler answers
        try:
            started = time.monotonic()
            peers.extend(_stalled(host, port) for _ in range(MAX_HANDLERS))
            while (status := _probe(host, port)) != 503:
                assert time.monotonic() - started < READ_DEADLINE_S / 2, f"not flooded: {status}"
                time.sleep(0.1)
            order = new_order(
                kind=KIND_GRANT,
                session_id=f"hs-{secrets.token_hex(8)}",  # holds nothing: only the answer matters
                decision_id=None,
                action="revoke",
                target=OrderTarget(
                    kind="Pod",
                    namespace=AGENTS,
                    name="flood-probe",
                    uid="00000000-0000-0000-0000-000000000000",
                ),
                now=time.time(),
                expires_at=None,
            )
            answer = post_grant_envelope(host, port, sign_order(key, order), 5.0)
            assert answer == (True, "revoked", None, None)  # no scope, no isolation form
            assert time.monotonic() - started < READ_DEADLINE_S, "the flood may have ended"
            assert _probe(host, port) == 503  # the general handlers are still held
        finally:
            for peer in peers:
                peer.close()
