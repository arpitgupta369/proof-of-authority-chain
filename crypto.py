"""
crypto.py - Minimal secp256k1 ECDSA for the PoA chain (EDUCATIONAL).

This is real elliptic-curve cryptography over the secp256k1 curve (the same
curve Bitcoin and Ethereum use), implemented with Python big-int arithmetic
(pow / modular inverse). It exists so block seals are genuine public-key
signatures: any node can verify a block was sealed by a given validator, and
nobody can forge a seal without that validator's private key.

Key/nonce material comes from the `secrets` module (a CSPRNG). We NEVER use the
`random` module for anything secret - `random` is a deterministic Mersenne
Twister and is not safe for keys or ECDSA nonces.

WARNING: from-scratch, textbook ECDSA. It is NOT constant-time and NOT
side-channel hardened. Learning only; never protect real value with it.
"""

import hashlib
import secrets

# --- secp256k1 domain parameters -------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F  # field prime
A = 0                                                                    # curve: y^2 = x^3 + 7
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # group order
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)  # generator point


def inv(x, m):
    """Modular inverse. Python 3.8+ supports pow(x, -1, m)."""
    return pow(x, -1, m)


def point_add(p1, p2):
    """Add two points on secp256k1. None is the point at infinity (identity)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None  # P + (-P) = infinity
    if p1 == p2:
        m = (3 * x1 * x1 + A) * inv(2 * y1, P) % P  # tangent slope (doubling)
    else:
        m = (y2 - y1) * inv(x2 - x1, P) % P          # chord slope
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, point):
    """Compute k*point via double-and-add."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


# --- keys & addresses ------------------------------------------------------
def gen_private_key():
    """A private key is a random scalar in [1, N-1], drawn from a CSPRNG."""
    return secrets.randbelow(N - 1) + 1


def private_to_public(priv):
    """Public key = priv * G (an EC point)."""
    return scalar_mult(priv, G)


def pubkey_bytes(pub):
    """Uncompressed SEC serialization: 0x04 || X(32) || Y(32)."""
    x, y = pub
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def address(pub):
    """
    Derive a 20-byte validator address from a public key.

    SIMPLIFICATION: Ethereum uses keccak256, but the stdlib only ships SHA3
    (sha3_256 != keccak256 - different padding). We use sha256 of the
    uncompressed pubkey, last 20 bytes. The scheme is a stand-in; the security
    argument (address binds to the key) is unchanged.
    """
    if pub is None:
        return None
    return "0x" + hashlib.sha256(pubkey_bytes(pub)).digest()[-20:].hex()


# --- ECDSA -----------------------------------------------------------------
def sign(msg_hash, priv):
    """
    ECDSA sign of a 32-byte digest with private key `priv`.

    The per-signature nonce `k` is drawn from `secrets` (CSPRNG). Reusing or
    leaking k would expose the private key, so it must never come from `random`.
    """
    z = int.from_bytes(msg_hash, "big") % N
    while True:
        k = secrets.randbelow(N - 1) + 1
        R = scalar_mult(k, G)
        r = R[0] % N
        if r == 0:
            continue
        s = (inv(k, N) * (z + r * priv)) % N
        if s == 0:
            continue
        return (r, s)


def verify(msg_hash, sig, pub):
    """Verify an ECDSA signature against public key `pub`. Returns bool."""
    if sig is None or pub is None:
        return False
    r, s = sig
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(msg_hash, "big") % N
    w = inv(s, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    X = point_add(scalar_mult(u1, G), scalar_mult(u2, pub))
    if X is None:
        return False
    return (X[0] % N) == r
