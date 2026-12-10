# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Throwaway TLS material for the tests, made at test time with the standard library only.

No key or certificate is committed: each test makes a fresh Ed25519 CA and a server certificate
for ``localhost`` and ``127.0.0.1`` in its own temporary folder. Ed25519 signing follows the
reference code of RFC 8032; the certificates are DER written by hand. This is test code: it is
slow, not constant time, and must never sign anything real.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

# --- Ed25519 (RFC 8032, section 6) ---------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

Point = tuple[int, int, int, int]


def _add(a: Point, b: Point) -> Point:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa = (y1 - x1) * (y2 - x2) % _P
    pb = (y1 + x1) * (y2 + x2) % _P
    pc = t1 * 2 * _D * t2 % _P
    pd = z1 * 2 * z2 % _P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, point: Point) -> Point:
    result: Point = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G: Point = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(point: Point) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    x, y = x * zinv % _P, y * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _expand(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, digest[32:]


def _hash_int(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % _L


def public_key(seed: bytes) -> bytes:
    return _compress(_mul(_expand(seed)[0], _G))


def sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _expand(seed)
    public = _compress(_mul(a, _G))
    r = _hash_int(prefix, message)
    big_r = _compress(_mul(r, _G))
    s = (r + _hash_int(big_r, public, message) * a) % _L
    return big_r + int.to_bytes(s, 32, "little")


# --- DER ----------------------------------------------------------------------------------


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + body


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _int(value: int) -> bytes:
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return _tlv(0x02, raw)


def _bits(data: bytes, unused: int = 0) -> bytes:
    return _tlv(0x03, bytes([unused]) + data)


def _octets(data: bytes) -> bytes:
    return _tlv(0x04, data)


_ED25519 = _seq(_tlv(0x06, bytes([0x2B, 0x65, 0x70])))  # 1.3.101.112, no parameters
_CN = _tlv(0x06, bytes([0x55, 0x04, 0x03]))  # 2.5.4.3
_BASIC_CONSTRAINTS = _tlv(0x06, bytes([0x55, 0x1D, 0x13]))
_KEY_USAGE = _tlv(0x06, bytes([0x55, 0x1D, 0x0F]))
_SUBJECT_ALT_NAME = _tlv(0x06, bytes([0x55, 0x1D, 0x11]))
_SUBJECT_KEY_ID = _tlv(0x06, bytes([0x55, 0x1D, 0x0E]))
_AUTHORITY_KEY_ID = _tlv(0x06, bytes([0x55, 0x1D, 0x23]))
_TRUE = _tlv(0x01, b"\xff")


def _name(common_name: str) -> bytes:
    return _seq(_tlv(0x31, _seq(_CN, _tlv(0x0C, common_name.encode()))))


def _time(moment: datetime) -> bytes:
    return _tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode())


def _extension(oid: bytes, value: bytes, critical: bool = False) -> bytes:
    return _seq(oid, *([_TRUE] if critical else []), _octets(value))


def _pem(label: str, der: bytes) -> str:
    import base64

    body = base64.encodebytes(der).decode().replace("\n", "")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----", ""])


@dataclass(frozen=True)
class _Identity:
    seed: bytes
    public: bytes
    name: str

    @property
    def key_id(self) -> bytes:
        return hashlib.sha1(self.public, usedforsecurity=False).digest()


def _identity(name: str) -> _Identity:
    seed = secrets.token_bytes(32)
    return _Identity(seed, public_key(seed), name)


def _certificate(subject: _Identity, issuer: _Identity, *, ca: bool, ip: bool = True) -> bytes:
    now = datetime.now(timezone.utc)
    if ca:
        usage = _bits(b"\x06", 1)  # keyCertSign, cRLSign
        basic = _seq(_TRUE)
    else:
        usage = _bits(b"\x80", 7)  # digitalSignature
        basic = _seq()
    extensions = [
        _extension(_BASIC_CONSTRAINTS, basic, critical=True),
        _extension(_KEY_USAGE, usage, critical=True),
        _extension(_SUBJECT_KEY_ID, _octets(subject.key_id)),
        _extension(_AUTHORITY_KEY_ID, _seq(_tlv(0x80, issuer.key_id))),
    ]
    if not ca:
        ips = [_tlv(0x87, bytes([127, 0, 0, 1]))] if ip else []
        names = _seq(_tlv(0x82, b"localhost"), *ips)
        extensions.append(_extension(_SUBJECT_ALT_NAME, names))
    tbs = _seq(
        _tlv(0xA0, _int(2)),
        _int(secrets.randbits(63) | 1),
        _ED25519,
        _name(issuer.name),
        _seq(_time(now - timedelta(hours=1)), _time(now + timedelta(days=1))),
        _name(subject.name),
        _seq(_ED25519, _bits(subject.public)),
        _tlv(0xA3, _seq(*extensions)),
    )
    return _seq(tbs, _ED25519, _bits(sign(issuer.seed, tbs)))


def _private_key(identity: _Identity) -> bytes:
    return _seq(_int(0), _ED25519, _octets(_octets(identity.seed)))


@dataclass(frozen=True)
class TlsFiles:
    """A CA certificate, and a server certificate and key that it signed, as PEM files."""

    ca: Path
    cert: Path
    key: Path


def make_tls(folder: Path, ca_name: str = "bladerunner test CA", *, ip: bool = True) -> TlsFiles:
    """A fresh CA and a ``localhost`` / ``127.0.0.1`` server certificate, written in ``folder``.
    With ``ip`` False the certificate names ``localhost`` only."""
    folder.mkdir(parents=True, exist_ok=True)
    ca, server = _identity(ca_name), _identity("localhost")
    files = TlsFiles(folder / "ca.crt", folder / "server.crt", folder / "server.key")
    files.ca.write_text(_pem("CERTIFICATE", _certificate(ca, ca, ca=True)), encoding="ascii")
    files.cert.write_text(
        _pem("CERTIFICATE", _certificate(server, ca, ca=False, ip=ip)), encoding="ascii"
    )
    files.key.write_text(_pem("PRIVATE KEY", _private_key(server)), encoding="ascii")
    return files
