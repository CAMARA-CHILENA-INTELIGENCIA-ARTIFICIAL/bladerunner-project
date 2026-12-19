# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's credential on its way from the granter to the engine (TASK-034, ADR-017 item 1).

The granter answers a ``cchia_token`` order over plain HTTP on the pod network, so the token
travels sealed: encrypted and authenticated with keys derived from ``K_grant``, and bound to the
order it answers. ``seal_token`` (granter) and ``open_token`` (engine) are the only two ends.

The construction is encrypt-then-MAC from the standard library (the image has no cipher, and the
orders already rest on HMAC-SHA256):

* the context is the canonical JSON of the order's id, nonce and session, after 32 random bytes
  (the salt) that the granter draws for each answer;
* two keys, one to encrypt and one to authenticate, are HMAC-SHA256 of ``K_grant`` over a label of
  their own and that context (``OrderKey._derive``). An order's nonce is used once and the salt is
  fresh, so no key ever encrypts two answers, even if a restarted granter answers an order again;
* the keystream is HMAC-SHA256 of a block counter under the first key; the tag is HMAC-SHA256 of
  the salt and the ciphertext under the second, compared in constant time before anything is
  decrypted.

The answer is the base64 of ``salt | ciphertext | tag``. An answer to another order, changed,
replayed or made without ``K_grant`` does not open (``TokenRefused``, one fixed text). The length of
the token is not hidden. A ``CchiaToken`` never shows its text: not in a ``repr``, a log or an
exception of this module.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Final

from bladerunner.hunt.canonical import canonical
from bladerunner.policy.capability import Order, OrderKey

# The longest token that fits, sealed and in base64, in an answer of ``remote.MAX_ANSWER_BYTES``.
MAX_TOKEN_CHARS: Final = 2800
_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")  # a JWT
_SIZE: Final = hashlib.sha256().digest_size  # of the salt, of a keystream block and of the tag
_MAX_SEALED_CHARS: Final = 4096
_ENCRYPT: Final = b"bladerunner cchia_token v1 encrypt\x00"
_AUTHENTICATE: Final = b"bladerunner cchia_token v1 authenticate\x00"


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
    if len(raw) <= 2 * _SIZE:
        raise TokenRefused
    salt, data, tag = raw[:_SIZE], raw[_SIZE:-_SIZE], raw[-_SIZE:]
    encrypt, authenticate = _keys(key, order, salt)
    if not hmac.compare_digest(_mac(authenticate, salt + data), tag):
        raise TokenRefused
    try:
        content = json.loads(_xor(encrypt, data))
        if type(content) is not dict or set(content) != {"token", "expires_at"}:
            raise ValueError("fields")
        return CchiaToken(**content)
    except (ValueError, RecursionError):
        raise TokenRefused from None


def _seal(key: OrderKey, order: Order, data: bytes) -> str:
    salt = secrets.token_bytes(_SIZE)
    encrypt, authenticate = _keys(key, order, salt)
    hidden = _xor(encrypt, data)
    return base64.b64encode(salt + hidden + _mac(authenticate, salt + hidden)).decode("ascii")


def _keys(key: OrderKey, order: Order, salt: bytes) -> tuple[bytes, bytes]:
    bound = {"order_id": order.order_id, "nonce": order.nonce, "session_id": order.session_id}
    context = salt + canonical(bound)
    return key._derive(_ENCRYPT + context), key._derive(_AUTHENTICATE + context)


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _xor(key: bytes, data: bytes) -> bytes:
    blocks = range((len(data) + _SIZE - 1) // _SIZE)
    stream = b"".join(_mac(key, block.to_bytes(8, "big")) for block in blocks)
    return bytes(a ^ b for a, b in zip(data, stream, strict=False))
