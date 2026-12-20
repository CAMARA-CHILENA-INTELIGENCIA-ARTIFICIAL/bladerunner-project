# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How evidence is counted: in blocks of ``BLOCK_BYTES``, as the kubelet counts the evidence
volume. The sensors' limits (``hunt.session``) and the engine's quota over every session
(``engine.sessions``) count the same way, so a limit in bytes says what the volume loses: an event
of 300 bytes takes a whole block."""

from __future__ import annotations

from typing import Final

BLOCK_BYTES: Final = 4096  # what one file or folder takes at least
EVENT_ENVELOPE_BYTES: Final = 2048  # what the evidence adds to an event's payload


def blocks(size: int) -> int:
    """The bytes that a file of ``size`` bytes takes."""
    return max(1, -(-size // BLOCK_BYTES)) * BLOCK_BYTES


def stored_bytes(payload: int) -> int:
    """The bytes that an event with a payload of ``payload`` bytes takes."""
    return blocks(payload + EVENT_ENVELOPE_BYTES)
