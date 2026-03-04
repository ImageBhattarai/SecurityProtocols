# crypto_utils.py
import secrets
import hmac
import hashlib
from dataclasses import dataclass

def rand_nonzero(bits: int) -> int:
    """Generate a random positive integer with up to `bits` bits, rejecting 0."""
    while True:
        x = secrets.randbits(bits)
        if x != 0:
            return x

def derive_session_key(na: int, nb: int, m_bits: int = 128) -> int:
    """
    Paper: KS = (NA XOR NB) mod M, where M stores a 128-bit value to limit key size.
    We'll implement M = 2^m_bits so mod limits the result to m_bits.
    """
    M = 1 << m_bits
    ks = (na ^ nb) % M
    if ks == 0:
        # Paper says restart if KS == 0
        raise ValueError("Derived KS == 0; rerun with new NA/NB.")
    return ks

def hmac_sha256(key_bytes: bytes, msg: bytes) -> bytes:
    return hmac.new(key_bytes, msg, hashlib.sha256).digest()

def int_to_fixed_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, byteorder="big", signed=False)

def ks_to_bytes(ks: int, length: int = 16) -> bytes:
    """
    128-bit key => 16 bytes.
    """
    return int_to_fixed_bytes(ks, length)
