"""HPKE X-Wing key material. Never persist an unprotected capture seed."""

from hashlib import sha256, shake_256
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import keys
from .errors import XsiarError

DOMAIN = b"XS-HYK01"
PUBLIC_SIZE = 1216
WRAP_SIZE = 1168


def generate_seed():
    return token_bytes(32)


def _parts(seed):
    if not isinstance(seed, bytes) or len(seed) != 32 or seed == bytes(32):
        raise XsiarError("Expected a nonzero 32-byte X-Wing seed.")
    raw = shake_256(seed).digest(96)
    return MLKEM768PrivateKey.from_seed_bytes(raw[:64]), X25519PrivateKey.from_private_bytes(
        raw[64:]
    )


def public(seed):
    a, b = _parts(seed)
    return a.public_key().public_bytes_raw() + b.public_key().public_bytes_raw()


def parse(data):
    if not isinstance(data, bytes) or len(data) != PUBLIC_SIZE:
        raise XsiarError("Expected a binary X-Wing public key.")
    try:
        return hpke.MLKEM768X25519PublicKey(
            MLKEM768PublicKey.from_public_bytes(data[:1184]),
            X25519PublicKey.from_public_bytes(data[1184:]),
        )
    except ValueError as exc:
        raise XsiarError("Invalid X-Wing public key.") from exc


def fingerprint(pub):
    parse(pub)
    return sha256(pub).hexdigest()


def protect(seed, **factors):
    _parts(seed)
    return keys._protect_seed(DOMAIN, seed, **_options(factors))


def _options(factors):
    if set(factors) - {"passphrase", "passkey"}:
        raise XsiarError("Unknown protection option.")
    return {k: factors.get(k) for k in ("passphrase", "passkey")}


def policy(data):
    return keys.policy(data, domain=DOMAIN, seed_size=32)


def unlock(data, **factors):
    return keys._open_seed(data, DOMAIN, 32, decoder=bytes, **_options(factors))


def _suite():
    return hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def wrap(pub, secret, info):
    try:
        return _suite().encrypt(secret, parse(pub), info)
    except ValueError as exc:
        raise XsiarError("Invalid recipient public key.") from exc


def unwrap(seed, blob, info):
    try:
        if len(blob) != WRAP_SIZE:
            raise ValueError
        value = _suite().decrypt(blob, hpke.MLKEM768X25519PrivateKey(*_parts(seed)), info)
        if len(value) != 32 or value == bytes(32):
            raise ValueError
        return value
    except (InvalidTag, ValueError) as exc:
        raise XsiarError("Cannot authenticate the wrapped key.") from exc
