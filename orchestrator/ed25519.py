#!/usr/bin/env python3
# language: Python 3, file: orchestrator/ed25519.py
# Minimal RFC 8032 Ed25519 (pure stdlib). Used only by the local re-signing
# helper so ParallaxPacker can establish its own trust root without depending
# on the `cryptography` wheel being installable on the build host.
from __future__ import annotations

import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
BY = (4 * pow(5, P - 2, P)) % P


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


BX = _xrecover(BY)
B = (BX, BY)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    k = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + k, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - k, P - 2, P) % P
    return (x3, y3)


def _scalarmult(pt: tuple[int, int], n: int) -> tuple[int, int]:
    if n == 0:
        return (0, 1)
    q = _scalarmult(pt, n // 2)
    q = _edwards(q, q)
    if n & 1:
        q = _edwards(q, pt)
    return q


def _encode(pt: tuple[int, int]) -> bytes:
    x, y = pt
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return bytes(out)


def _decode(data: bytes) -> tuple[int, int]:
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    x = _xrecover(y)
    if x & 1 != sign:
        x = P - x
    return (x, y)


def public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode(_scalarmult(B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    A = _encode(_scalarmult(B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    R = _encode(_scalarmult(B, r))
    k = int.from_bytes(hashlib.sha512(R + A + message).digest(), "little") % L
    s = (r + k * a) % L
    return R + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        A = _decode(public)
        R = _decode(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= L:
            return False
        k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
        left = _scalarmult(B, s)
        right = _edwards(R, _scalarmult(A, k))
        return _encode(left) == _encode(right)
    except Exception:
        return False
