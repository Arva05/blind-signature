"""Pedagogical textbook RSA blind-signature primitives.

This module mirrors the equations used in the accompanying paper:

    m' = m * r^e mod n
    s' = (m')^d mod n
    s  = s' * r^(-1) mod n
    verify: s^e mod n == m

Security warning:
    This is NOT an implementation of RSABSSA (RFC 9474). It uses raw RSA over
    a SHA-256 digest so that the intermediate values are easy to inspect. Do
    not use it for real whistleblowing data or any production system.
"""
from __future__ import annotations

import math
from typing import TypeAlias

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Util.number import getRandomRange, inverse

PublicKey: TypeAlias = tuple[int, int]   # (e, n)
PrivateKey: TypeAlias = tuple[int, int]  # (d, n)


def generate_keys(bits: int = 2048) -> tuple[PublicKey, PrivateKey]:
    """Generate the authority's RSA key pair."""
    if bits < 1024:
        raise ValueError("The experimental key size must be at least 1024 bits.")
    key = RSA.generate(bits)
    return (key.e, key.n), (key.d, key.n)


def hash_message(message: bytes, n: int) -> int:
    """Map SHA-256(message) to an integer in the RSA modulus."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    digest = SHA256.new(message).digest()
    value = int.from_bytes(digest, byteorder="big") % n
    if value == 0:
        raise ValueError("The digest mapped to zero; hash a domain-separated value instead.")
    return value


def blind(message_rep: int, public_key: PublicKey) -> tuple[int, int]:
    """Blind a message representative and return (blinded_message, r)."""
    e, n = public_key
    if not 0 < message_rep < n:
        raise ValueError("message_rep must be in the range 1..n-1")

    while True:
        r = getRandomRange(2, n - 1)
        if math.gcd(r, n) == 1:
            break

    blinded_message = (message_rep * pow(r, e, n)) % n
    return blinded_message, r


def sign_blinded(blinded_message: int, private_key: PrivateKey) -> int:
    """Sign a blinded representative with the authority's private key."""
    d, n = private_key
    if not 0 < blinded_message < n:
        raise ValueError("blinded_message must be in the range 1..n-1")
    return pow(blinded_message, d, n)


def unblind(blinded_signature: int, r: int, public_key: PublicKey) -> int:
    """Remove the blinding factor from the authority's response."""
    _, n = public_key
    if not 0 < blinded_signature < n:
        raise ValueError("blinded_signature must be in the range 1..n-1")
    if math.gcd(r, n) != 1:
        raise ValueError("r has no inverse modulo n")
    return (blinded_signature * inverse(r, n)) % n


def verify(message_rep: int, signature: int, public_key: PublicKey) -> bool:
    """Verify the final signature with the authority's public key."""
    e, n = public_key
    if not (0 < message_rep < n and 0 < signature < n):
        return False
    return pow(signature, e, n) == message_rep


def candidate_blinding_factor(
    blinded_signature: int,
    final_signature: int,
    n: int,
) -> int:
    """Return r_ij = s'_i * s_j^(-1) mod n for the ambiguity test."""
    if math.gcd(final_signature, n) != 1:
        raise ValueError("final_signature has no inverse modulo n")
    return (blinded_signature * inverse(final_signature, n)) % n


def transcript_is_consistent(
    blinded_message: int,
    blinded_signature: int,
    message_rep: int,
    final_signature: int,
    public_key: PublicKey,
) -> bool:
    """Check whether one issuance transcript is algebraically consistent
    with one final message-signature pair.

    For valid textbook RSA values, every valid transcript should be consistent
    with every valid final pair. The paper evaluates the complete 20 x 20
    matrix rather than checking only the diagonal.
    """
    e, n = public_key
    try:
        r_candidate = candidate_blinding_factor(
            blinded_signature,
            final_signature,
            n,
        )
    except ValueError:
        return False

    expected = (message_rep * pow(r_candidate, e, n)) % n
    return blinded_message == expected
