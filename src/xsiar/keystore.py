"""Password protection for software keys. No filesystem policy here."""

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
from .memory import Buffers, temporary
from .sign import HybridSigningKey

KEY = b"XS-KEY03"
SIGN = b"XS-SIG03"


def params(memory: int = 65536, time: int = 3, lanes: int = 4) -> bytes:
    """Bound resource cost. Does not compensate for weak passwords."""
    require(65536 <= memory <= 262144 and 3 <= time <= 6 and 4 <= lanes <= 8)
    return token_bytes(16) + memory.to_bytes(4, "big") + bytes([time, lanes, 0])


def stretch(phrase: str, p: bytes, out: Buffers, creating: bool = False) -> bytearray:
    """Stretch NFC UTF-8 credentials. No Python memory erasure guarantee."""
    require(len(p) == 23 and p[-1] == 0 and isinstance(phrase, str) and 1 <= len(phrase) <= 4096)
    if creating and len(phrase) < 15:
        warnings.warn(
            "Short passphrase. Use at least 15 random characters.", UserWarning, stacklevel=2
        )
    memory = int.from_bytes(p[16:20], "big")
    require(65536 <= memory <= 262144 and 3 <= p[20] <= 6 and 4 <= p[21] <= 8)
    result = out.new(32)
    try:
        kdf = Argon2id(salt=p[:16], length=32, iterations=p[20], lanes=p[21], memory_cost=memory)
        encoded = bytearray(unicodedata.normalize("NFC", phrase), "utf-8")
        try:
            # The 51.0.1 stub narrows this input to bytes. The pinned backend
            # accepts writable buffers, tested against the bytes API on each OS.
            written = kdf.derive_into(encoded, result)  # type: ignore[arg-type]
            require(written == len(result))
        finally:
            encoded[:] = bytes(len(encoded))
        return result
    except ValueError:
        fail()


def factor(phrase: str | None, p: bytes, out: Buffers, creating: bool = False) -> bytes | bytearray:
    """Require exactly the declared factor. Does not identify a particular holder."""
    require(bool(p) == (phrase is not None))
    return b"" if phrase is None else stretch(phrase, p, out, creating)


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
    with temporary() as work:
        if isinstance(key, HybridSigningKey):
            domain = SIGN
            raw = work.new(64)
            raw[:32] = key._d.private_bytes_raw()
            raw[32:] = key._e.private_bytes_raw()
        else:
            require(type(key) is HybridPrivateKey)
            domain = KEY
            raw = work.new(96)
            raw[:64] = key._m.private_bytes_raw()
            raw[64:] = key._x.private_bytes_raw()
        head = domain + p + token_bytes(12)
        box = ChaCha20Poly1305(stretch(phrase, p, work, True))
        return head + box.encrypt(head[-12:], raw, head)


def unlock(blob: bytes, phrase: str) -> HybridSigningKey | HybridPrivateKey:
    """Open into temporary seed buffers. File access checks are separate."""
    require((blob[:8], len(blob)) in ((KEY, 155), (SIGN, 123)))
    with temporary() as work:
        raw = work.new(len(blob) - 59)
        try:
            box = ChaCha20Poly1305(stretch(phrase, blob[8:31], work))
            require(box.decrypt_into(blob[31:43], blob[43:], blob[:43], raw) == len(raw))
        except (InvalidTag, ValueError):
            fail()
        if blob.startswith(SIGN):
            with memoryview(raw) as view:
                return HybridSigningKey(
                    MLDSA65PrivateKey.from_seed_bytes(view[:32]),
                    Ed25519PrivateKey.from_private_bytes(view[32:]),
                )
        return HybridPrivateKey._from_seed(raw)
