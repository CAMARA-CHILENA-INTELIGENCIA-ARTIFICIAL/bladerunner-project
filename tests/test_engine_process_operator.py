# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine process as deployed (``build_engine``) answers the operator's commands, and an
extension is verified with the policy's signers through the same verifier as every approval
(c4b1 concern 2: production denied every extension)."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.controller.rpc import resolve_target_handler
from bladerunner.controller.server import ControlServer
from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.engine_process import build_engine
from bladerunner.policy.engine import NoContainmentChecker
from tests.test_controller_processes import _engine_settings, _keys, _write
from tests.test_policy_engine import signed_policy

UID = "0b5e7f9a-1111-4222-8333-944455556666"


@pytest.fixture(autouse=True)
def _forget_signer() -> Iterator[None]:
    yield
    sshsig._forget_binary()


@pytest.fixture
def resolver_port() -> Iterator[int]:
    """The controller's resolver, over TCP for the test (a Unix socket in the pod)."""
    resolver = StaticTargetResolver({("kind-bladerunner", "agents", "Pod", "agent-0"): UID})
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"resolve_target": resolve_target_handler(resolver)}, authorize=lambda c: True
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1])
    finally:
        server.close()
        thread.join(5)


def test_the_engine_process_answers_the_operator_and_verifies_an_extension(
    tmp_path: Path, approval_keys: dict[str, Path], ssh_keygen: str, resolver_port: int
) -> None:
    policy = signed_policy(tmp_path, approval_keys)
    signer = _write(tmp_path, "signer-real.json", {"ssh_keygen": ssh_keygen})
    settings = _engine_settings(
        tmp_path, policy_dir=str(policy.signers_path.parent), signer_config=str(signer)
    )
    runtime = build_engine(
        settings,
        load_key=_keys,
        connect_controller=lambda: socket.create_connection(("127.0.0.1", resolver_port), 5),
    )
    handlers = runtime.handlers

    def call(op: str, **args: Any) -> Any:
        return handlers[op](args)

    opened = call(
        "session.open",
        namespace="agents",
        kind="Pod",
        name="agent-0",
        ttl_s=600,
        mode="observe",
        policy=None,
        actor="alice",
    )
    session_id = opened["session_id"]
    engine = runtime.sessions.engine(session_id)
    assert engine is not None and type(engine._checker) is NoContainmentChecker
    asked = call("session.extension_request", session_id=session_id, actor="carol", extra_s=300)
    data = asked["request"].encode("ascii")
    with pytest.raises(RequestRefused, match="extension_rejected"):
        call(
            "session.extend",
            session_id=session_id,
            actor="mallory",
            extra_s=300,
            request=asked["request"],
            signatures=[sshsig.sign(data, approval_keys["mallory@operator"]).decode("ascii")],
        )
    extended = call(
        "session.extend",
        session_id=session_id,
        actor="carol",
        extra_s=300,
        request=asked["request"],
        signatures=[sshsig.sign(data, approval_keys["carol@security"]).decode("ascii")],
    )
    assert extended["expires_at"] == asked["session_expires_at"]
    events = sorted((Path(settings.evidence_dir) / session_id / "events").iterdir())
    types = [json.loads(path.read_bytes())["type"] for path in events]
    assert types.count("ttl_extended") == 1
    assert types.count("approval_accepted") == 1
