"""Bounded, versioned private-key protection. No stored biometric templates."""

from collections.abc import Callable
from hashlib import sha256
from secrets import token_bytes

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey as Private
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey as Public
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import XsiarError
from .xcqe import fingerprint as _fp
from .xcqe import generate_key as generate_key

# A trusted local provider receives the stored credential ID or None to enroll.
Provider = Callable[[bytes | None, bytes], tuple[bytes, bytes]]
MAGIC = b"XS-KEY02"
LEGACY = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
MAX_KEY = 16384


def public_pem(key: Public) -> bytes:
    """Serialize an ML-KEM-1024 public key."""
    if not isinstance(key, Public):
        raise XsiarError("Expected an ML-KEM-1024 public key.")
    return key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


def load_public(data: bytes) -> Public:
    try:
        if len(data) > MAX_KEY or data.count(b"-----BEGIN") != 1:
            raise ValueError
        key = ser.load_pem_public_key(data)
        if (
            not isinstance(key, Public)
            or data.strip().replace(b"\r\n", b"\n") != public_pem(key).strip()
        ):
            raise ValueError
        return key
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise XsiarError("Expected one XSIAR public PEM.") from exc


def fingerprint(key: Public) -> str:
    """Return SHA-256 of the raw public key as lowercase hex."""
    return _fp(key).hex()


def _validate_phrase(value: str, creating: bool) -> None:
    if not isinstance(value, str) or len(value.encode()) > 1024 or not value.strip():
        raise XsiarError("Supply a passphrase up to 1024 UTF-8 bytes.")
    if creating and (len(value.strip()) < 15 or value.strip().isdecimal()):
        raise XsiarError(
            "Use a long passphrase (15+ characters). Use device verification for PINs."
        )


def _phrase(value: str, salt: bytes, creating: bool) -> bytes:
    _validate_phrase(value, creating)
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive(
        value.encode()
    )


def _device(provider, credential, salt, domain=MAGIC):
    if provider is None:
        raise XsiarError("This key needs a passkey provider.")
    result = provider(credential, sha256(domain + b"/prf/" + salt).digest())
    if not isinstance(result, tuple) or len(result) != 2:
        raise XsiarError("Device verification failed.")
    cid, material = result
    if (
        not isinstance(cid, bytes)
        or not 1 <= len(cid) <= 1023
        or (credential is not None and cid != credential)
        or not isinstance(material, bytes)
        or len(material) != 32
        or material == bytes(32)
    ):
        raise XsiarError("Device verification failed.")
    return cid, material


def _cipher(header, factors):
    k = HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=sha256(header).digest(),
        info=header[:8] + b"/private",
    ).derive(factors)
    return ChaCha20Poly1305(k)


def lock(
    key: Private, *, passphrase: str | None = None, passkey: Provider | None = None
) -> bytes:
    """Protect a private key with a phrase, a WebAuthn PRF, or BOTH factors."""
    if not isinstance(key, Private):
        raise XsiarError("Expected an ML-KEM-1024 private key.")
    return _protect_seed(MAGIC, key.private_bytes_raw(), passphrase, passkey)


def _protect_seed(domain, seed, passphrase, passkey):
    mode = int(passphrase is not None) + 2 * int(passkey is not None)
    if not mode:
        raise XsiarError("Choose a passphrase or passkey.")
    salt, nonce = token_bytes(32), token_bytes(12)
    factors = _phrase(passphrase, salt, True) if mode & 1 else b""
    cid = b""
    if mode & 2:
        cid, material = _device(passkey, None, salt, domain)
        factors += material
    head = domain + bytes([mode]) + salt + nonce + len(cid).to_bytes(2, "big") + cid
    return head + _cipher(head, factors).encrypt(nonce, seed, head)


def policy(data: bytes, *, domain: bytes = MAGIC, seed_size: int = 64) -> int:
    if not isinstance(data, bytes) or len(data) > MAX_KEY:
        raise XsiarError("Invalid key file.")
    if domain == MAGIC and data.startswith(LEGACY):
        return 1
    fixed_size = 55 + seed_size + 16
    if not data.startswith(domain) or len(data) < fixed_size:
        raise XsiarError("Invalid key file.")
    mode = data[8]
    n = int.from_bytes(data[53:55], "big")
    if (
        mode not in (1, 2, 3)
        or n > 1023
        or bool(mode & 2) != bool(n)
        or len(data) != fixed_size + n
    ):
        raise XsiarError("Invalid key metadata.")
    return mode


def recovery_credential(data: bytes) -> bytes:
    """Read the credential ID of a newly generated device-protected envelope."""
    if not policy(data) & 2:
        raise XsiarError("A device credential was required.")
    return data[55 : 55 + int.from_bytes(data[53:55], "big")]


def unlock(
    data: bytes, *, passphrase: str | None = None, passkey: Provider | None = None
) -> Private:
    """Open a protected key. Only provide the factors selected at creation."""
    return _open_seed(data, MAGIC, 64, passphrase, passkey, Private.from_seed_bytes)


def _open_seed(data, domain, seed_size, passphrase, passkey, decoder):
    mode = policy(data, domain=domain, seed_size=seed_size)
    if mode != int(passphrase is not None) + 2 * int(passkey is not None):
        raise XsiarError("Provide exactly the factors used to protect this key.")
    try:
        if domain == MAGIC and data.startswith(LEGACY):
            if not passphrase:
                raise ValueError
            sk = ser.load_pem_private_key(data, passphrase.encode())
            if not isinstance(sk, Private):
                raise ValueError
            return sk
        tail = seed_size + 16
        head, salt, nonce = data[:-tail], data[9:41], data[41:53]
        factors = _phrase(passphrase, salt, False) if mode & 1 else b""
        if mode & 2:
            factors += _device(passkey, head[55:], salt, domain)[1]
        seed = _cipher(head, factors).decrypt(nonce, data[-tail:], head)
        return decoder(seed)
    except XsiarError:
        raise
    except (InvalidTag, ValueError, UnsupportedAlgorithm, TypeError) as exc:
        raise XsiarError("Cannot unlock key. Verify credentials and file integrity.") from exc
