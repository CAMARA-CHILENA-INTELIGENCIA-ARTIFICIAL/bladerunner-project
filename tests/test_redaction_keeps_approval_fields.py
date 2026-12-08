# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The evidence redactor must not take the fields of an approval for secrets.

A signature, a nonce, the head of the chain and the hashes of an approval are recorded in the
evidence and checked again later. If the redactor replaced one with a fingerprint, a valid
approval would be rejected, or one could not be told from a forged one.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

SESSION_ID = "hs-0123456789abcdef"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _armored_signature() -> str:
    body = base64.b64encode(hashlib.sha512(b"signature").digest() * 3).decode()
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return (
        "\n".join(["-----BEGIN SSH SIGNATURE-----", *lines, "-----END SSH SIGNATURE-----"]) + "\n"
    )


def test_signature_nonce_head_and_hashes_survive_the_redactor(tmp_path: Path) -> None:
    info = SessionInfo(
        session_id=SESSION_ID,
        scope=SCOPE,
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="ana",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )
    store = EvidenceStore(tmp_path, info, clock=ManualClock(NOW))
    nonce = "0123456789abcdef0123456789abcdef"  # pragma: allowlist secret - fixed test nonce, not a credential
    payload: dict[str, object] = {
        "armored_signature": _armored_signature(),
        "nonce": nonce,
        "upto_head": _digest("head"),
        "sha256": _digest("checkpoint"),
        "payload_sha256": _digest("payload"),
        "signatures_sha256": [_digest("first"), _digest("second")],
        "signed_head": {"seq": 3, "sha256": _digest("signed")},
        "current_head": _digest("current"),
        "principals": ["alice@operator", "bob@security"],
    }
    citation = store.append("session", "approval_probe", payload)
    seq = int(citation.rsplit("/", 1)[1])

    _, event = store.read_event(seq)
    assert event["payload"] == payload
