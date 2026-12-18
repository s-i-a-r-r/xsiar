"""One authenticated envelope for binary data. Separate from the recovery format."""

from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .core import LIMIT
from .errors import XsiarError
from .keys import _phrase

MAGIC = b"XS-BOX01"
CIPHERS = {"chacha20": (1, ChaCha20Poly1305), "aes256": (2, AESGCM)}
# magic, suite, key source, random salt, random nonce
BASE = 8 + 1 + 1 + 32 + 12
KEM_SIZE = 1568
MAX_PACKET = LIMIT + BASE + KEM_SIZE + 16
MAX_CONTEXT = 65536


def generate_secret() -> bytes:
    """Create a new 256-bit random secret. Keep it private, separate from the message."""
    return token_bytes(32)


def _source(key, passphrase, recipient):
    if sum(x is not None for x in (key, passphrase, recipient)) != 1:
        raise XsiarError("Specify exactly one key, passphrase or recipient.")
    if key is not None and (not isinstance(key, bytes) or len(key) != 32):
        raise XsiarError("A shared key must be 32 random bytes.")
    return 1 if key is not None else 2 if passphrase is not None else 3


def _cipher(header, material):
    for code, cipher in CIPHERS.values():
        if header[8] == code:
            key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=header[10:42],
                info=header[:10] + b"/data",
            ).derive(material)
            return cipher(key)
    raise XsiarError("Unknown cipher suite.")


def _check(data, context, bound):
    if not isinstance(data, bytes) or len(data) > bound:
        raise XsiarError("Invalid data or message exceeds the 16 MiB limit.")
    if not isinstance(context, bytes) or len(context) > MAX_CONTEXT:
        raise XsiarError("Context must be bytes up to 64 KiB.")


def seal(
    data: bytes,
    *,
    key: bytes | None = None,
    passphrase: str | None = None,
    recipient: MLKEM1024PublicKey | None = None,
    cipher: str = "chacha20",
    context: bytes = b"",
) -> bytes:
    """Seal bytes for one shared secret, passphrase or ML-KEM-1024 public key.

    The optional context must be reproduced exactly at decryption. It is not serialized.
    """
    _check(data, context, LIMIT)
    mode = _source(key, passphrase, recipient)
    if cipher not in CIPHERS:
        raise XsiarError("Choose chacha20 or aes256.")
    salt, nonce = token_bytes(32), token_bytes(12)
    header = MAGIC + bytes((CIPHERS[cipher][0], mode)) + salt + nonce
    if mode == 3:
        if not isinstance(recipient, MLKEM1024PublicKey):
            raise XsiarError("Expected a recipient ML-KEM-1024 public key.")
        key, ct = recipient.encapsulate()
        header += ct
    elif mode == 2:
        key = _phrase(passphrase, salt, True)
    return header + _cipher(header, key).encrypt(nonce, data, header + context)


def open_sealed(
    packet: bytes,
    *,
    key: bytes | None = None,
    passphrase: str | None = None,
    private_key: MLKEM1024PrivateKey | None = None,
    context: bytes = b"",
) -> bytes:
    """Return authenticated plaintext or raise XsiarError. No cipher fallback."""
    _check(packet, context, MAX_PACKET)
    mode = _source(key, passphrase, private_key)
    size = BASE + (KEM_SIZE if mode == 3 else 0)
    if (
        not size + 16 <= len(packet) <= size + 16 + LIMIT
        or not packet.startswith(MAGIC)
        or packet[9] != mode
        or packet[8] not in (1, 2)
    ):
        raise XsiarError("Invalid envelope or wrong key type.")
    header = packet[:size]
    try:
        if mode == 3:
            if not isinstance(private_key, MLKEM1024PrivateKey):
                raise XsiarError("Expected an ML-KEM-1024 private key.")
            key = private_key.decapsulate(header[BASE:])
        elif mode == 2:
            key = _phrase(passphrase, header[10:42], False)
        return _cipher(header, key).decrypt(header[42:54], packet[size:], header + context)
    except InvalidTag as exc:
        raise XsiarError("Authentication failed. Check key, context and data.") from exc
