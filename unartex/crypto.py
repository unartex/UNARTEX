# Copyright (C) 2026 The UNARTEX Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Ed25519 signatures, pure Python, no dependencies.

This is the reference algorithm from RFC 8032, kept small and readable
because the project promises to run anywhere Python 3.11+ runs, with
nothing to install. It signs mandates, envelopes, verdicts, and audit
entries -- small messages, low volume -- so pure-Python speed is not a
problem here.

Honest limits, stated plainly:

- It is not constant-time. Don't use it where a timing side channel on
  the signing key is in your threat model; swap in a vetted library
  behind this same interface if that matters to you.
- Keys are 32-byte seeds stored as hex in files you control. Custody
  is yours; see docs/operating.md.

The test suite checks this implementation against the RFC 8032 test
vectors, so "it signs and verifies with itself" isn't the only claim.
"""

from __future__ import annotations

import hashlib
import secrets

_q = 2**255 - 19
_l = 2**252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * pow(5, _q - 2, _q)) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q)


def _ext(P):
    x, y = P
    return (x, y, 1, (x * y) % _q)


def _affine(P):
    X, Y, Z, _T = P
    zi = pow(Z, _q - 2, _q)
    return ((X * zi) % _q, (Y * zi) % _q)


def _add(P, Q):
    # Extended coordinates (Hisil et al.), a = -1. Same curve as the
    # RFC 8032 reference code; just without an inversion per addition.
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _q
    B = ((Y1 + X1) * (Y2 + X2)) % _q
    C = (2 * _d * T1 * T2) % _q
    D = (2 * Z1 * Z2) % _q
    E, F, G, H = B - A, D - C, D + C, B + A
    return ((E * F) % _q, (G * H) % _q, (F * G) % _q, (E * H) % _q)


def _edwards(P, Q):
    return _affine(_add(_ext(P), _ext(Q)))


def _scalarmult(P, e: int):
    result = (0, 1, 1, 0)
    addend = _ext(P)
    while e:
        if e & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        e >>= 1
    return _affine(result)


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _isoncurve(P) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _decodeint(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    x = _xrecover(y)
    if x & 1 != ((s[31] >> 7) & 1):
        x = _q - x
    P = (x, y)
    if not _isoncurve(P):
        raise ValueError("point is not on the curve")
    return P


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def public_key(seed: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return _encodepoint(_scalarmult(_B, _clamp(_H(seed))))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign a message. Returns a 64-byte signature."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = _clamp(h)
    pub = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(_H(h[32:] + message), "little") % _l
    R = _scalarmult(_B, r)
    S = (r + int.from_bytes(_H(_encodepoint(R) + pub + message), "little") * a) % _l
    return _encodepoint(R) + _encodeint(S)


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a signature. Returns False rather than raising on junk."""
    try:
        if len(pub) != 32 or len(signature) != 64:
            return False
        R = _decodepoint(signature[:32])
        A = _decodepoint(pub)
        S = _decodeint(signature[32:])
        if S >= _l:
            return False
        h = int.from_bytes(_H(signature[:32] + pub + message), "little")
        # [S]B = R + [h]A
        left = _scalarmult(_B, S)
        right = _edwards(R, _scalarmult(A, h))
        return left == right
    except (ValueError, ArithmeticError):
        return False


def generate_seed() -> bytes:
    return secrets.token_bytes(32)
