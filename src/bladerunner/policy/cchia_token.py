# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's credential on its way from the granter to the engine (TASK-034, ADR-017 item 1).

The granter answers a ``cchia_token`` order over plain HTTP on the pod network, so the token
travels sealed: encrypted and authenticated with keys derived from ``K_grant``, and bound to the
order it answers. ``seal_token`` (granter) and ``open_token`` (engine) are the only two ends.

The cipher is AES-256-GCM of ``cryptography`` (ADR-017, amendment 1):

* the key is the answer's own: HMAC-SHA256 of ``K_grant`` (``OrderKey._derive``) over a label and 32
  random bytes, the salt, that the granter draws for each answer. No key seals two answers, so the
  random 96-bit nonce of GCM never repeats under one, even if a restarted granter answers an order
  again;
* the order's id, nonce and session are the associated data, as canonical JSON: an answer opens only
  for the order it answers.

The answer is the base64 of ``salt | nonce | ciphertext | tag``. An answer to another order, changed,
replayed or made without ``K_grant`` does not open (``TokenRefused``, one fixed text). The length of
the token is not hidden. A ``CchiaToken`` never shows its text: not in a ``repr``, a log or an
exception of this module.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bladerunner.hunt.canonical import canonical
from bladerunner.policy.capability import Order, OrderKey

# The longest token that fits, sealed and in base64, in an answer of ``remote.MAX_ANSWER_BYTES``.
MAX_TOKEN_CHARS: Final = 2800
_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")  # a JWT
_SALT: Final = 32
_NONCE: Final = 12  # bytes: what GCM takes as it is
_TAG: Final = 16
_MAX_SEALED_CHARS: Final = 4096
_LABEL: Final = b"bladerunner cchia_token v2 aes-256-gcm\x00"


class TokenRefused(PermissionError):
    """The sealed answer is not this order's token. Says nothing more."""

    def __init__(self) -> None:
        super().__init__("the sealed token was refused")


@dataclass(frozen=True)
class CchiaToken:
    """A short-lived token of ``bladerunner-cchia``, for one run of CCHIA. Its shape is checked: it
    is later written into a kubeconfig."""

    token: str = field(repr=False)
    expires_at: int  # whole seconds since the epoch

    def __post_init__(self) -> None:
        if (
            type(self.token) is not str
            or len(self.token) > MAX_TOKEN_CHARS
            or not _TOKEN.fullmatch(self.token)
            or type(self.expires_at) is not int
            or not 0 < self.expires_at < 2**53
        ):
            raise ValueError("malformed cchia token")


def seal_token(key: OrderKey, order: Order, token: CchiaToken) -> str:
    """``token`` sealed under ``key`` as the answer to ``order``. The granter's end."""
    content = {"token": token.token, "expires_at": token.expires_at}
    return _seal(key, order, json.dumps(content, separators=(",", ":")).encode())


def open_token(key: OrderKey, order: Order, sealed: str) -> CchiaToken:
    """The token sealed in the answer to ``order``, or ``TokenRefused``. The engine's end."""
    if type(sealed) is not str or len(sealed) > _MAX_SEALED_CHARS:
        raise TokenRefused
    try:
        raw = base64.b64decode(sealed, validate=True)
    except (binascii.Error, ValueError):
        raise TokenRefused from None
    if len(raw) <= _SALT + _NONCE + _TAG:
        raise TokenRefused
    salt, nonce, data = raw[:_SALT], raw[_SALT : _SALT + _NONCE], raw[_SALT + _NONCE :]
    try:
        content = json.loads(_cipher(key, salt).decrypt(nonce, data, _associated(order)))
        if type(content) is not dict or set(content) != {"token", "expires_at"}:
            raise ValueError("fields")
        return CchiaToken(**content)
    except (InvalidTag, ValueError, RecursionError):
        raise TokenRefused from None


def _seal(key: OrderKey, order: Order, data: bytes) -> str:
    salt, nonce = secrets.token_bytes(_SALT), secrets.token_bytes(_NONCE)
    sealed = _cipher(key, salt).encrypt(nonce, data, _associated(order))
    return base64.b64encode(salt + nonce + sealed).decode("ascii")


def _cipher(key: OrderKey, salt: bytes) -> AESGCM:
    return AESGCM(key._derive(_LABEL + salt))


def _associated(order: Order) -> bytes:
    names = {"order_id": order.order_id, "nonce": order.nonce, "session_id": order.session_id}
    return canonical(names)
