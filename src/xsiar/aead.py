"""Payload protection. Signer and key commitment checks belong to the caller."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .errors import require
from .suites import Suite

LIMIT = 16 * 1024 * 1024
CHUNK = 65536


def cipher(suite: Suite, key: bytes | bytearray) -> ChaCha20Poly1305 | AESGCM:
    """Select an authenticated cipher. Does not negotiate or infer algorithms."""
    require(isinstance(suite, Suite) and len(key) == 32)
    return AESGCM(key) if suite is Suite.AES256 else ChaCha20Poly1305(key)


def padme(n: int) -> int:
    """Compute the size bucket. Does not conceal the bucket itself."""
    require(n >= 1)
    e = n.bit_length() - 1
    mask = (1 << (e - e.bit_length())) - 1
    return (n + mask) & ~mask


def padded_size(n: int, stream: bool = False) -> int:
    """Include the inner length and minimum bucket. Does not enforce the outer size."""
    size = max(256, padme(n + 8))
    return min(size, CHUNK + 8) if stream else size


def pad_data(data: bytes, stream: bool = False) -> bytes:
    """Encode a canonical length and zero suffix. Does not encrypt them."""
    n = len(data)
    require(n < CHUNK if stream else padded_size(n) <= LIMIT)
    return n.to_bytes(8, "big") + data + bytes(padded_size(n, stream) - n - 8)


def unpad(data: bytes, stream: bool = False) -> bytes:
    """Reject impossible lengths and nonzero padding only after authentication."""
    n = int.from_bytes(data[:8], "big")
    require(
        n + 8 <= len(data) and (not stream or n < CHUNK) and padded_size(n, stream) == len(data)
    )
    require(not any(data[n + 8 :]))
    return data[8 : 8 + n]
