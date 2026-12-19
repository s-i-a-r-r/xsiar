"""Domain separated derivations. These functions do not authenticate senders."""

from hashlib import sha256
from hmac import digest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive(secret: bytes, salt: bytes, label: bytes, length: int = 32) -> bytes:
    """Derive a labeled secret from high entropy input. Does not stretch passwords."""
    return HKDF(hashes.SHA512(), length, salt, b"XSIAR/v3/" + label).derive(secret)


def schedule(
    secrets: list[bytes], fps: tuple[bytes, ...], header: bytes, extra: bytes = b""
) -> tuple[bytes, bytes]:
    """Bind every ordered secret and header to the key. No subset key is created."""
    salt = sha256(header).digest()
    root = derive(b"".join(secrets) + extra, salt, b"root" + b"".join(fps))
    key = derive(root, salt, b"payload")
    check = derive(root, salt, b"commit")
    return key, digest(check, b"XSIAR/v3/commitment" + salt + key, "sha256")
