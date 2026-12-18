"""One explicit conversion at a time. No decoder guessing, no fallback after failure."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from hashlib import sha256
from secrets import compare_digest

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM,
    AESGCM,
    AESGCMSIV,
    ChaCha20Poly1305,
)

from . import box
from .errors import XsiarError
from .xcqe import LIMIT

AEAD = {
    "aes-gcm": AESGCM,
    "aes-ccm": AESCCM,
    "aes-gcm-siv": AESGCMSIV,
    "chacha20-poly1305": ChaCha20Poly1305,
}
SOURCES = (*AEAD, "fernet", "xsb", "rsa-oaep-sha256", "verified-export")
MAX_INPUT = 4 * ((LIMIT + 75) // 3)
FAIL = "Source could not be verified. Check the format, key, context and data."


def _decode(data, source, secret, aad):
    if source in AEAD:
        if not isinstance(secret, bytes) or not 28 <= len(data) <= LIMIT + 28:
            raise ValueError
        return AEAD[source](secret).decrypt(data[:12], data[12:], aad)
    if source == "xsb":
        if isinstance(secret, str):
            return box.open_sealed(data, passphrase=secret, context=aad)
        if isinstance(secret, bytes):
            return box.open_sealed(data, key=secret, context=aad)
        return box.open_sealed(data, private_key=secret, context=aad)
    if aad:
        raise ValueError
    if source == "fernet":
        if (
            not isinstance(secret, bytes)
            or len(secret) != 44
            or urlsafe_b64encode(urlsafe_b64decode(data)) != data
            or urlsafe_b64encode(urlsafe_b64decode(secret)) != secret
        ):
            raise ValueError
        return Fernet(secret).decrypt(data)
    if source == "rsa-oaep-sha256" and isinstance(secret, rsa.RSAPrivateKey):
        return secret.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
    if source == "verified-export" and secret is None:
        return data
    raise ValueError


def migrate(
    data,
    *,
    source,
    old_secret=None,
    source_context=b"",
    context=None,
    key=None,
    passphrase=None,
    identity=None,
    cipher="chacha20",
    expected_sha256=None,
):
    """Return a verified XS-BOX01 packet. expected_sha256 is a trusted 32-byte digest."""
    box._check(data, source_context, MAX_INPUT)
    if context is None:
        context = source_context
    if source_context and not context:
        raise XsiarError("Cannot silently remove the record context.")
    if source == "verified-export" and expected_sha256 is None:
        raise XsiarError("Supply an independent trusted SHA-256 of the original plaintext.")
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, bytes) or len(expected_sha256) != 32
    ):
        raise XsiarError("Invalid trusted digest.")
    if (key is not None and old_secret == key) or (
        passphrase is not None and old_secret == passphrase
    ):
        raise XsiarError("Use fresh destination credentials.")
    try:
        raw = _decode(data, source, old_secret, source_context)
        if expected_sha256 is not None and not compare_digest(
            sha256(raw).digest(), expected_sha256
        ):
            raise ValueError
        if source == "fernet" and key is not None and key == urlsafe_b64decode(old_secret):
            raise ValueError
    except (ValueError, TypeError, InvalidTag, InvalidToken, OverflowError) as exc:
        raise XsiarError(FAIL) from exc
    if (
        isinstance(identity, box.MLKEM1024PrivateKey)
        and isinstance(old_secret, box.MLKEM1024PrivateKey)
        and compare_digest(
            identity.public_key().public_bytes_raw(), old_secret.public_key().public_bytes_raw()
        )
    ):
        raise XsiarError("Use a fresh destination identity.")
    if identity is not None and not isinstance(identity, box.MLKEM1024PrivateKey):
        raise XsiarError("A private ML-KEM-1024 key is required for round-trip verification.")
    result = box.seal(
        raw,
        key=key,
        passphrase=passphrase,
        recipient=identity.public_key() if identity else None,
        cipher=cipher,
        context=context,
    )
    restored = box.open_sealed(
        result, key=key, passphrase=passphrase, private_key=identity, context=context
    )
    if not compare_digest(restored, raw):
        raise XsiarError("Round-trip verification failed.")
    return result
