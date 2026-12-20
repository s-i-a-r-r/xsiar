"""Domain separated derivations. These functions do not authenticate senders."""

import hmac
from collections.abc import Sequence
from hashlib import sha256

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import require
from .memory import Buffers, temporary


def derive(
    secret: bytes | bytearray, salt: bytes, label: bytes, out: Buffers, length: int = 32
) -> bytearray:
    """Write a labeled secret into scoped storage. Does not stretch passwords."""
    result = out.new(length)
    hkdf = HKDF(hashes.SHA512(), length, salt, b"XSIAR/v3/" + label)
    require(hkdf.derive_into(secret, result) == length)
    return result


def schedule(
    secrets: Sequence[bytearray],
    fps: tuple[bytes, ...],
    header: bytes,
    out: Buffers,
    extra: bytes | bytearray = b"",
) -> tuple[bytearray, bytes]:
    """Keep only the payload key in the caller's scope. No subset key is created."""
    salt = sha256(header).digest()
    with temporary() as work:
        material = work.new(32 * len(secrets) + len(extra))
        for index, secret in enumerate(secrets):
            require(len(secret) == 32)
            material[index * 32 : (index + 1) * 32] = secret
        material[32 * len(secrets) :] = extra
        root = derive(material, salt, b"root" + b"".join(fps), work)
        key = derive(root, salt, b"payload", out)
        check = derive(root, salt, b"commit", work)
        mac = hmac.new(check, b"XSIAR/v3/commitment" + salt, "sha256")
        mac.update(key)
        return key, mac.digest()
