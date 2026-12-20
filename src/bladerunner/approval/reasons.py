# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Why an approval was rejected. Declared in the order in which they are checked.

The first failure wins, so an approval that fails several checks reports the earliest one:

1. The payload: ``not_canonical`` (bytes that are JSON but not the canonical spelling),
   ``bad_payload`` (not JSON, not a valid payload v2, too large, too many signatures, or a request
   that is not bytes).
2. The signatures: ``bad_signature`` (none, not an SSH signature, a known key that did not sign
   these bytes, or the signers could not be prepared for ssh-keygen), ``signer_tool_untrusted``
   (the configured ssh-keygen is missing, fails the trust check or is older than OpenSSH 8.2:
   no signature is checked with it), ``signer_busy`` (no ssh-keygen slot was free within the
   wait: nothing more is run for the request), ``unknown_signer``, ``role_not_allowed``,
   ``two_person_missing``.
3. The proposal: ``wrong_session``, ``wrong_proposal``, ``wrong_action`` (also an ``extend_ttl``
   payload, which only ``extend_ttl`` takes, and a ``promote_enforce`` payload, which only
   ``promote`` takes, and a ``release_containment`` payload, which only a release takes),
   ``wrong_rung`` (also ``skip_from_rung`` and its
   justification), ``wrong_target``, ``wrong_session_expiry`` (an extension whose
   ``session_expires_at`` is not the expiry that this extension would give, or a promotion whose
   ``session_expires_at`` is not the session's current expiry), ``already_promoted`` (a
   ``promote_enforce`` payload for a session already in ``enforce``),
   ``wrong_containment`` (a release whose ``applied`` is not what the session holds applied),
   ``corroborations_mismatch`` (``corroborations_sha256`` is not the hash of the verdicts that
   the proposal's ``proposal_opened`` holds in the evidence, or that event is not one; an event
   that cannot be read is ``evidence_unreadable``).
4. The object: ``target_unresolved`` (the resolver failed: the UID is unknown, which is never the
   signed one), ``target_recreated`` (another uid, or no object;
   for a release, a uid other than the one its actions were applied to in the evidence: the
   resolver is not asked, so it is good after the pod was replaced).
5. The evidence: ``checkpoint_not_found``, ``checkpoint_superseded``, ``evidence_unreadable`` (an
   event that cannot be read, such as a deleted session folder), ``evidence_changed`` (the hash on
   disk is not the signed one, the chain is broken, or a later event is not valid),
   ``nonce_mismatch``, ``transitions_since``, ``late_observation``.
6. Time: ``expired_wall``, ``expired_monotonic``, ``issued_too_early``, ``validity_too_long``
   (any window outside (0, maximum], or one that ends more than the maximum plus the tolerance
   after the checkpoint).
7. The session: ``session_closed``, ``session_expired``, ``out_of_scope``.
8. The nonce: ``nonce_reused`` (also a nonce store that fails).
"""

from __future__ import annotations

from enum import Enum


class ReasonCode(str, Enum):
    NOT_CANONICAL = "not_canonical"
    BAD_PAYLOAD = "bad_payload"
    BAD_SIGNATURE = "bad_signature"
    SIGNER_TOOL_UNTRUSTED = "signer_tool_untrusted"
    SIGNER_BUSY = "signer_busy"
    UNKNOWN_SIGNER = "unknown_signer"
    ROLE_NOT_ALLOWED = "role_not_allowed"
    TWO_PERSON_MISSING = "two_person_missing"
    WRONG_SESSION = "wrong_session"
    WRONG_PROPOSAL = "wrong_proposal"
    WRONG_ACTION = "wrong_action"
    WRONG_RUNG = "wrong_rung"
    WRONG_TARGET = "wrong_target"
    WRONG_SESSION_EXPIRY = "wrong_session_expiry"
    ALREADY_PROMOTED = "already_promoted"
    WRONG_CONTAINMENT = "wrong_containment"
    CORROBORATIONS_MISMATCH = "corroborations_mismatch"
    TARGET_UNRESOLVED = "target_unresolved"
    TARGET_RECREATED = "target_recreated"
    CHECKPOINT_NOT_FOUND = "checkpoint_not_found"
    CHECKPOINT_SUPERSEDED = "checkpoint_superseded"
    EVIDENCE_UNREADABLE = "evidence_unreadable"
    EVIDENCE_CHANGED = "evidence_changed"
    NONCE_MISMATCH = "nonce_mismatch"
    TRANSITIONS_SINCE = "transitions_since"
    LATE_OBSERVATION = "late_observation"
    EXPIRED_WALL = "expired_wall"
    EXPIRED_MONOTONIC = "expired_monotonic"
    ISSUED_TOO_EARLY = "issued_too_early"
    VALIDITY_TOO_LONG = "validity_too_long"
    SESSION_CLOSED = "session_closed"
    SESSION_EXPIRED = "session_expired"
    OUT_OF_SCOPE = "out_of_scope"
    NONCE_REUSED = "nonce_reused"
