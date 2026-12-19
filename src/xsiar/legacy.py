"""Isolated v1/v2 import only. No current-format dispatch or legacy writer."""

from hashlib import sha256
from secrets import compare_digest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey as Private
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .aead import LIMIT
from .errors import fail, require


def old_key(data: bytes, phrase: str) -> Private:
    """Read historical encrypted PKCS8 or password-only key files. No new key generation."""
    try:
        if data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            k = serialization.load_pem_private_key(data, phrase.encode())
            if isinstance(k, Private):
                return k
            fail()
        require(len(data) == 135 and data.startswith(b"XS-KEY02\1") and data[53:55] == bytes(2))
        secret = Argon2id(
            salt=data[9:41], length=32, iterations=3, lanes=4, memory_cost=65536
        ).derive(phrase.encode())
        key = HKDF(hashes.SHA512(), 32, sha256(data[:55]).digest(), b"XS-KEY02/private").derive(
            secret
        )
        return Private.from_seed_bytes(
            ChaCha20Poly1305(key).decrypt(data[41:53], data[55:], data[:55])
        )
    except (ValueError, InvalidTag):
        fail()


def join_parts(first: bytes, second: bytes) -> bytes:
    """Reassemble historical archive bytes. Authentication follows separately."""
    a, b = sorted((first, second))
    require(
        a.startswith(b"XS-PART1")
        and b.startswith(b"XS-PART1")
        and len(a) == len(b) >= 49
        and a[8] < b[8] < 3
        and a[9:49] == b[9:49]
    )
    n = int.from_bytes(a[41:49], "big")
    require(7780 <= n <= LIMIT + 7780 and len(a) == 49 + (n + 1) // 2)
    left, right = a[49:], b[49:]
    if b[8] == 2:
        other = bytes(x ^ y for x, y in zip(left, right, strict=True))
        left, right = (left, other) if a[8] == 0 else (other, left)
    full = left + right
    require(full[n:] == bytes(n % 2) and sha256(full[:n]).digest() == a[9:41])
    return full[:n]


def read_archive(packet: bytes, keys: list[Private]) -> bytes:
    """Authenticate an old packet with its historical keys. Does not accept a current packet."""
    require(
        7780 <= len(packet) <= LIMIT + 7780
        and packet[:8] in (b"XSIAR01!", b"XSIAR02!")
        and len(keys) == 2
    )
    h = packet[:4820]
    nonce = h[8:20]

    def derive(raw: bytes, label: bytes, size: int = 32) -> bytes:
        """Reproduce the original KDF for imports only."""
        return HKDF(hashes.SHA512(), size, sha256(h).digest(), h[:8] + label).derive(raw)

    try:
        ids = [h[i : i + 32] for i in range(20, 4820, 1600)]
        require(len(set(ids)) == 3)
        values = {}
        for k in keys:
            i = ids.index(sha256(k.public_key().public_bytes_raw()).digest())
            values[i] = k.decapsulate(h[52 + i * 1600 : 1620 + i * 1600])
        i, j = sorted(values)
        pair = bytes([i, j])
        pos = 4820 + 48 * ((0, 1), (0, 2), (1, 2)).index((i, j))
        q = packet[4964:7764]
        cipher = ChaCha20Poly1305(derive(values[i] + values[j], b"wrap" + pair))
        root = cipher.decrypt(nonce, packet[pos : pos + 48], h + pair + (q if h[6] == 50 else b""))
        digits = [x % 5 for x in derive(root, b"phase", 512) if x < 255]
        require(len(digits) >= 448)
        table = bytearray(2800)
        token = bytearray()
        for n in range(112):
            a, b, c, d = digits[n * 4 : n * 4 + 4]
            s = (q[25 * n + 5 * ((1 + a + c) % 5)] - a - b - d * (1 + a)) % 5
            token.append(s)
            for x in range(5):
                t = (x + a + c) % 5
                for r in range(5):
                    table[25 * n + 5 * t + r] = (
                        s * x + a * x**3 + b * x + d * (x + a) + t * r * r
                    ) % 5
        msg = ChaCha20Poly1305(derive(root, b"payload" + token)).decrypt(
            nonce, packet[7764:], packet[:7764]
        )
        require(compare_digest(table, q))
        return msg
    except (ValueError, InvalidTag):
        fail()
