"""Explicit historical readers. No negotiation, online credentials or legacy encryption."""

from hashlib import sha256, shake_256
from pathlib import Path
from typing import BinaryIO

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .aead import LIMIT
from .errors import fail, require
from .files import read
from .legacy import old_key

FORMATS = (
    "export",
    "aes-gcm",
    "aes-ccm",
    "aes-gcm-siv",
    "chacha20-poly1305",
    "fernet",
    "rsa-oaep-sha256",
    "xsb",
    "xsa",
)


def _legacy_password(password: str | None, salt: bytes) -> bytes:
    """Use the original byte encoding only for historical containers."""
    if not password:
        fail()
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive(
        password.encode()
    )


def _decode(data: bytes, kind: str, secret: bytes, password: str | None, aad: bytes) -> bytes:
    """Authenticate explicitly selected legacy messages. No bare RSA or guessing."""
    if kind == "xsb":
        require(data[:8] == b"XS-BOX01" and len(data) >= 70 and data[8] in (1, 2))
        mode = data[9]
        offset = 1622 if mode == 3 else 54
        require(offset + 16 <= len(data) <= LIMIT + offset + 16)
        if mode == 1:
            require(len(secret) == 32)
            material = secret
        elif mode == 2:
            require(not secret)
            material = _legacy_password(password, data[10:42])
        else:
            require(mode == 3)
            material = old_key(secret, password or "").decapsulate(data[54:offset])
        raw = HKDF(hashes.SHA256(), 32, data[10:42], data[:10] + b"/data").derive(material)
        return (ChaCha20Poly1305 if data[8] == 1 else AESGCM)(raw).decrypt(
            data[42:54], data[offset:], data[:offset] + aad
        )
    if kind == "rsa-oaep-sha256":
        require(not aad)
        load = (
            serialization.load_ssh_private_key
            if secret.startswith(b"-----BEGIN OPENSSH")
            else serialization.load_pem_private_key
        )
        key = load(secret, password.encode() if password else None)
        if not isinstance(key, rsa.RSAPrivateKey):
            fail()
        return key.decrypt(
            data,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
    if kind == "fernet":
        require(not aad and len(secret) == 44)
        return Fernet(secret).decrypt(data)
    require(28 <= len(data) <= LIMIT + 28)
    cipher = {
        "aes-gcm": AESGCM,
        "aes-ccm": AESCCM,
        "aes-gcm-siv": AESGCMSIV,
        "chacha20-poly1305": ChaCha20Poly1305,
    }[kind]
    return bytes(cipher(secret).decrypt(data[:12], data[12:], aad))


def convert(
    src: BinaryIO,
    dst: BinaryIO,
    kind: str,
    credential: Path | None,
    password: str | None,
    aad: bytes,
) -> None:
    """Decode into caller-private staging only. A failed conversion must discard the staging file."""
    try:
        require(len(aad) <= 65536)
        secret = read(credential, 65536, True) if credential else b""
        if kind != "xsa":
            maximum = 4 * ((LIMIT + 75) // 3)
            data = src.read(maximum + 1)
            require(len(data) <= maximum)
            plain = _decode(data, kind, secret, password, aad)
            require(len(plain) <= LIMIT)
            dst.write(plain)
            return
        header = src.read(50)
        require(
            len(header) == 50
            and header[:8] == b"XS-ARM01"
            and header[8] in (1, 2)
            and header[9] in (1, 2)
        )
        length = int.from_bytes(header[10:18], "big")
        salt = header[18:]
        if header[8] == 1:
            require(not secret)
            material = _legacy_password(password, salt)
        else:
            require(
                len(secret) == 103 and secret[:9] == b"XS-HYK01\x01" and secret[53:55] == bytes(2)
            )
            factors = _legacy_password(password, secret[9:41])
            k = HKDF(hashes.SHA512(), 32, sha256(secret[:55]).digest(), b"XS-HYK01/private").derive(
                factors
            )
            seed = ChaCha20Poly1305(k).decrypt(secret[41:53], secret[55:], secret[:55])
            expanded = shake_256(seed).digest(96)
            hybrid = hpke.MLKEM768X25519PrivateKey(
                MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
                X25519PrivateKey.from_private_bytes(expanded[64:]),
            )
            wrapper = src.read(1168)
            require(len(wrapper) == 1168)
            material = hpke.Suite(
                hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM
            ).decrypt(wrapper, hybrid, header)
            require(len(material) == 32 and material != bytes(32))
            header += wrapper
        binding = sha256(header + aad).digest()
        for i in range(max(1, (length + 1048575) // 1048576)):
            n = min(1048576, length - i * 1048576)
            ct = src.read(n + 16)
            require(len(ct) == n + 16)
            idx = i.to_bytes(8, "big")
            context = b"XS-ARM01/chunk" + binding + idx
            key = HKDF(hashes.SHA256(), 32, salt, context).derive(material)
            dst.write(
                (ChaCha20Poly1305 if header[9] == 1 else AESGCM)(key).decrypt(
                    salt[:4] + idx, ct, context
                )
            )
        require(not src.read(1))
    except Exception:
        fail()
