"""Pure-Python RFC 8032 Ed25519 signing and verification using Python stdlib only.

Zero third-party packages; runs identically under `python.exe -I -S -B -X utf8`.
Uses extended homogeneous coordinates (X, Y, Z, T) with constant-iteration curve
formulas over GF(2^255 - 19).
"""
from __future__ import annotations

import hashlib
import secrets


P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
_INV_121666 = pow(121666, P - 2, P)
D = (-121665 * _INV_121666) % P
I_CONST = pow(2, (P - 1) // 4, P)

_BY = (4 * pow(5, P - 2, P)) % P
_U_B = (_BY * _BY - 1) % P
_V_B = (D * _BY * _BY + 1) % P
_X_B = (_U_B * pow(_V_B, 3, P) * pow((_U_B * pow(_V_B, 7, P)) % P, (P - 5) // 8, P)) % P
if (_V_B * _X_B * _X_B) % P != _U_B:
    _X_B = (_X_B * I_CONST) % P
if _X_B % 2 != 0:
    _X_B = P - _X_B
BASE = (_X_B, _BY, 1, (_X_B * _BY) % P)
IDENTITY = (0, 1, 1, 0)


def point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d_term = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d_term - c) % P
    g = (d_term + c) % P
    h = (b + a) % P
    return (
        (e * f) % P,
        (g * h) % P,
        (f * g) % P,
        (e * h) % P,
    )


def point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % P == 0) and ((y1 * z2 - y2 * z1) % P == 0)


def scalarmult(point: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    acc = IDENTITY
    addend = point
    k = e
    while k > 0:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def _is_on_curve(x: int, y: int) -> bool:
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inv_z = pow(z, P - 2, P)
    ax = (x * inv_z) % P
    ay = (y * inv_z) % P
    out = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        out[31] |= 0x80
    return bytes(out)


def decode_point(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= P:
        return None
    x_sign = (data[31] >> 7) & 1

    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    v3 = pow(v, 3, P)
    v7 = (v3 * v3 * v) % P
    uv7 = (u * v7) % P
    x = (u * v3 * pow(uv7, (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 == u:
        pass
    elif vx2 == (-u) % P:
        x = (x * I_CONST) % P
    else:
        return None

    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = P - x
    if not _is_on_curve(x, y):
        return None
    return (x, y, 1, (x * y) % P)


def _expand_seed(seed: bytes) -> tuple[int, bytes, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    scalar = int.from_bytes(a_bytes, "little")
    prefix = h[32:]
    pub = encode_point(scalarmult(BASE, scalar))
    return scalar, prefix, pub


def generate_seed_hex() -> str:
    return secrets.token_bytes(32).hex()


def public_key_from_seed_hex(seed_hex: str) -> str:
    seed = bytes.fromhex(seed_hex)
    _, _, pub = _expand_seed(seed)
    return pub.hex()


def sign_bytes(seed: bytes, message: bytes) -> bytes:
    scalar, prefix, pub = _expand_seed(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_point = scalarmult(BASE, r)
    r_bytes = encode_point(r_point)
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % L
    s = (r + k * scalar) % L
    return r_bytes + s.to_bytes(32, "little")


def sign_hex(seed_hex: str, message: bytes) -> str:
    seed = bytes.fromhex(seed_hex)
    return sign_bytes(seed, message).hex()


def verify_bytes(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = decode_point(public_key)
    if a_point is None:
        return False
    r_bytes = signature[:32]
    s_bytes = signature[32:]
    r_point = decode_point(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(s_bytes, "little")
    if s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % L
    lhs = scalarmult(scalarmult(BASE, s), 8)
    rhs = scalarmult(point_add(r_point, scalarmult(a_point, k)), 8)
    return point_equal(lhs, rhs)


def verify_hex(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    if not isinstance(public_key_hex, str) or len(public_key_hex) != 64:
        return False
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        return False
    try:
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    if pub.hex() != public_key_hex or sig.hex() != signature_hex:
        return False
    return verify_bytes(pub, message, sig)


def self_test_rfc8032() -> bool:
    # RFC 8032 Section 7.1 TEST 1
    seed1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    pub1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig1 = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    if public_key_from_seed_hex(seed1) != pub1:
        return False
    if sign_hex(seed1, b"") != sig1:
        return False
    if not verify_hex(pub1, b"", sig1):
        return False
    if verify_hex(pub1, b"x", sig1):
        return False

    # RFC 8032 Section 7.1 TEST 2
    seed2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    pub2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    sig2 = (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    if public_key_from_seed_hex(seed2) != pub2:
        return False
    if sign_hex(seed2, b"\x72") != sig2:
        return False
    if not verify_hex(pub2, b"\x72", sig2):
        return False
    if verify_hex(pub2, b"\x73", sig2):
        return False

    # Reject non-canonical S >= L
    bad_s_sig = sig2[:64] + L.to_bytes(32, "little").hex()
    if verify_hex(pub2, b"\x72", bad_s_sig):
        return False

    return True


if __name__ == "__main__":
    ok = self_test_rfc8032()
    print("RFC8032_OK=" + str(ok))
    raise SystemExit(0 if ok else 2)
