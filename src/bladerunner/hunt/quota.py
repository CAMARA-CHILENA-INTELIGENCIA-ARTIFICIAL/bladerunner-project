# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How evidence is counted: in blocks of ``BLOCK_BYTES``, as the kubelet counts the evidence
volume. The sensors' limits (``hunt.session``) and the engine's quota over every session
(``engine.sessions``) count the same way, so a limit in bytes says what the volume loses: an event
of 300 bytes takes a whole block.

They do not add up to the same figure. The quota counts each file once it is written. A sensor is
charged before, for its payload and an envelope that is never smaller than the real one (300 to
800 bytes): an event within that difference of the end of a block is charged one block too many,
which only takes room from the sensor. And it is charged before redaction, whose marks can be
longer than short secrets: where the events do not come redacted (the engine's do: the controller
redacts them), a file can take more than was charged, and only the quota counts it."""

from __future__ import annotations

from typing import Final

BLOCK_BYTES: Final = 4096  # what one file or folder takes at least
EVENT_ENVELOPE_BYTES: Final = 1024  # more than the evidence adds to an event's payload


def blocks(size: int) -> int:
    """The bytes that a file of ``size`` bytes takes."""
    return max(1, -(-size // BLOCK_BYTES)) * BLOCK_BYTES


def stored_bytes(payload: int) -> int:
    """The bytes that an event with a payload of ``payload`` bytes takes."""
    return blocks(payload + EVENT_ENVELOPE_BYTES)
