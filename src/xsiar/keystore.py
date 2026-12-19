"""Password protection for v3 software keys. No filesystem policy here."""

import unicodedata
import warnings
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .errors import fail, require
from .keys import HybridPrivateKey
from .sign import HybridSigningKey

KEY = b"XS-KEY03"
SIGN = b"XS-SIG03"


def params(memory: int = 65536, time: int = 3, lanes: int = 4) -> bytes:
    """Bound resource cost. Does not compensate for weak passwords."""
    require(65536 <= memory <= 262144 and 3 <= time <= 6 and 4 <= lanes <= 8)
    return token_bytes(16) + memory.to_bytes(4, "big") + bytes([time, lanes, 0])


def stretch(phrase: str, p: bytes, creating: bool = False) -> bytes:
    """Stretch NFC UTF-8 credentials. No Python memory erasure guarantee."""
    require(len(p) == 23 and p[-1] == 0 and isinstance(phrase, str) and 1 <= len(phrase) <= 4096)
    if creating and len(phrase) < 15:
        warnings.warn(
            "Short passphrase. Use at least 15 random characters.", UserWarning, stacklevel=2
        )
    memory = int.from_bytes(p[16:20], "big")
    require(65536 <= memory <= 262144 and 3 <= p[20] <= 6 and 4 <= p[21] <= 8)
    try:
        return Argon2id(
            salt=p[:16], length=32, iterations=p[20], lanes=p[21], memory_cost=memory
        ).derive(unicodedata.normalize("NFC", phrase).encode())
    except ValueError:
        fail()


def factor(phrase: str | None, p: bytes, creating: bool = False) -> bytes:
    """Require exactly the declared factor. Does not identify a particular holder."""
    require(bool(p) == (phrase is not None))
    return b"" if phrase is None else stretch(phrase, p, creating)


def lock(
    key: HybridPrivateKey | HybridSigningKey,
    phrase: str,
    *,
    memory: int = 65536,
    time: int = 3,
    lanes: int = 4,
) -> bytes:
    """Seal a software seed and authenticate parameters. No passkey material allowed."""
    p = params(memory, time, lanes)
    if isinstance(key, HybridSigningKey):
        domain = SIGN
        raw = bytearray(key._d.private_bytes_raw() + key._e.private_bytes_raw())
    else:
        require(type(key) is HybridPrivateKey)
        domain = KEY
        raw = bytearray(key._m.private_bytes_raw() + key._x.private_bytes_raw())
    head = domain + p + token_bytes(12)
    try:
        return head + ChaCha20Poly1305(stretch(phrase, p, True)).encrypt(head[-12:], raw, head)
    finally:
        raw[:] = bytes(len(raw))


def unlock(blob: bytes, phrase: str) -> HybridSigningKey | HybridPrivateKey:
    """Open authenticated software keys. File access checks are separate."""
    require((blob[:8], len(blob)) in ((KEY, 155), (SIGN, 123)))
    try:
        raw = bytearray(
            ChaCha20Poly1305(stretch(phrase, blob[8:31])).decrypt(blob[31:43], blob[43:], blob[:43])
        )
    except (InvalidTag, ValueError):
        fail()
    try:
        if blob.startswith(SIGN):
            return HybridSigningKey(
                MLDSA65PrivateKey.from_seed_bytes(bytes(raw[:32])),
                Ed25519PrivateKey.from_private_bytes(bytes(raw[32:])),
            )
        return HybridPrivateKey._from_seed(bytes(raw))
    finally:
        raw[:] = bytes(len(raw))
