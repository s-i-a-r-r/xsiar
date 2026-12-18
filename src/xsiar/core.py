"""Version 2 packet codec with read support for version 1. Only encrypt and decrypt are public."""

from collections.abc import Sequence
from hashlib import sha256
from itertools import combinations
from secrets import compare_digest, randbelow, token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey as Private
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey as Public
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as AEAD
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import XsiarError

MAGIC = b"XSIAR02!"
FRAMED = b"XSIARF1!"
LEGACY = b"XSIAR01!"
PART = b"XS-PART1"
PAIRS = tuple(combinations(range(3), 2))
LIMIT = 16 * 1024 * 1024
ND = 112
H_LEN = 8 + 12 + 3 * (32 + 1568)
W_LEN = 3 * 48
Q_LEN = ND * 25
OVERHEAD = H_LEN + W_LEN + Q_LEN + 16
PART_HEADER = 8 + 1 + 32 + 8


def require(condition):
    if not condition:
        raise XsiarError("Invalid XSIAR input")


def xor(a, b):
    require(len(a) == len(b))
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def derive(key, header, label, length=32):
    return HKDF(
        algorithm=hashes.SHA512(),
        length=length,
        salt=sha256(header).digest(),
        info=header[:8] + label,
    ).derive(key)


def fingerprint(pk):
    require(isinstance(pk, Public))
    return sha256(pk.public_bytes_raw()).digest()


def masks(root, h):
    # 255 is discarded so every residue mod 5 has exactly 51 representatives.
    stream = derive(root, h, b"phase", ND * 4 + 64)
    digits = [v % 5 for v in stream if v < 255]
    require(len(digits) >= 4 * ND)
    return [digits[i : i + 4] for i in range(0, 4 * ND, 4)]


def offset(x, r, key):
    a, b, c, d = key
    y = (x + a) % 5
    t = (y + c) % 5
    return t, (a * x**3 + b * x + d * y + t * r * r) % 5


def encode(token, keys):
    """Exact exponents for 25 nonzero amplitudes per symbol, indexed by (t,r)."""
    require(len(token) == ND)
    q = bytearray(Q_LEN)
    for n, (s, key) in enumerate(zip(token, keys, strict=True)):
        require(s < 5)
        for x in range(5):
            for r in range(5):
                t, f = offset(x, r, key)
                q[25 * n + 5 * t + r] = (s * x + f) % 5
    return bytes(q)


def decode(q, keys):
    # Undo the phase at x=1,r=0. Canonicality is checked only after AEAD verification.
    require(len(q) == Q_LEN)
    token = bytearray()
    for n, key in enumerate(keys):
        t, f = offset(1, 0, key)
        token.append((q[25 * n + 5 * t] - f) % 5)
    return bytes(token)


def seal(msg, public_keys, *, framed=False):
    require(len(msg) <= LIMIT and len(public_keys) == 3)
    ids = [fingerprint(p) for p in public_keys]
    require(len(set(ids)) == 3)
    encaps = [p.encapsulate() for p in public_keys]
    nonce = token_bytes(12)
    h = (
        (FRAMED if framed else MAGIC)
        + nonce
        + b"".join(ids[i] + encaps[i][1] for i in range(3))
    )
    require(len(h) == H_LEN)
    root = token_bytes(32)
    token = bytes(randbelow(5) for _ in range(ND))
    q = encode(token, masks(root, h))
    wraps = bytearray()
    for i, j in PAIRS:
        pair = bytes([i, j])
        wk = derive(encaps[i][0] + encaps[j][0], h, b"wrap" + pair)
        wraps.extend(AEAD(wk).encrypt(nonce, root, h + pair + q))
    aad = h + bytes(wraps) + q
    payload_key = derive(root, h, b"payload" + token)
    return aad + AEAD(payload_key).encrypt(nonce, msg, aad)


def unseal(packet, private_keys, *, framed=False):
    require(OVERHEAD <= len(packet) <= LIMIT + OVERHEAD)
    require(packet.startswith(FRAMED if framed else (MAGIC, LEGACY)) and len(private_keys) == 2)
    h = packet[:H_LEN]
    nonce = h[8:20]
    records = [h[k : k + 1600] for k in range(20, H_LEN, 1600)]
    ids = [rec[:32] for rec in records]
    require(len(set(ids)) == 3)
    secrets = {}
    for sk in private_keys:
        require(isinstance(sk, Private))
        fp = fingerprint(sk.public_key())
        require(fp in ids)
        idx = ids.index(fp)
        require(idx not in secrets)
        secrets[idx] = sk.decapsulate(records[idx][32:])
    i, j = sorted(secrets)
    pair = bytes([i, j])
    start = H_LEN + 48 * PAIRS.index((i, j))
    wk = derive(secrets[i] + secrets[j], h, b"wrap" + pair)
    end = H_LEN + W_LEN + Q_LEN
    q = packet[H_LEN + W_LEN : end]
    # Bind the phase table to each wrap before interpreting it in v2.
    aad = h + pair + (b"" if h.startswith(LEGACY) else q)
    root = AEAD(wk).decrypt(nonce, packet[start : start + 48], aad)
    digits = masks(root, h)
    token = decode(q, digits)
    key = derive(root, h, b"payload" + token)
    msg = AEAD(key).decrypt(nonce, packet[end:], packet[:end])
    require(compare_digest(encode(token, digits), q))
    return msg


def split(packet):
    """Classical erasure coding. Parts by themselves do not provide secrecy."""
    n = len(packet)
    k = (n + 1) // 2
    left = packet[:k]
    right = packet[k:].ljust(k, b"\0")
    meta = sha256(packet).digest() + n.to_bytes(8, "big")
    return tuple(
        PART + bytes([i]) + meta + v for i, v in enumerate((left, right, xor(left, right)))
    )


def combine(parts, *, framed=False):
    require(len(parts) == 2 and all(isinstance(p, bytes) for p in parts))
    chunks = {}
    for block in parts:
        require(block.startswith(PART) and len(block) >= PART_HEADER)
        idx = block[8]
        require(idx < 3 and idx not in chunks)
        require(block[9:PART_HEADER] == parts[0][9:PART_HEADER])
        n = int.from_bytes(block[41:49], "big")
        require(OVERHEAD <= n <= LIMIT + OVERHEAD)
        require(len(block) == PART_HEADER + (n + 1) // 2)
        chunks[idx] = block[PART_HEADER:]
    if 0 not in chunks:
        chunks[0] = xor(chunks[1], chunks[2])
    if 1 not in chunks:
        chunks[1] = xor(chunks[0], chunks[2])
    raw = chunks[0] + chunks[1]
    require(raw[n:] == bytes(n % 2))
    packet = raw[:n]
    require(sha256(packet).digest() == parts[0][9:41])
    require(packet.startswith(FRAMED if framed else (MAGIC, LEGACY)))
    return packet


def encrypt(data: bytes, recipients: Sequence[Public]) -> tuple[bytes, bytes, bytes]:
    """Return three parts for three distinct public keys. Maximum input is 16 MiB."""
    if not isinstance(data, bytes) or len(data) > LIMIT:
        raise XsiarError("Expected bytes up to 16 MiB.")
    if len(recipients) != 3:
        raise XsiarError("Supply three different ML-KEM-1024 public keys.")
    if len({fingerprint(key) for key in recipients}) != 3:
        raise XsiarError("Duplicate recipient. Supply three different public keys.")
    return split(seal(data, tuple(recipients)))


def decrypt(parts: Sequence[bytes], keys: Sequence[Private]) -> bytes:
    """Recover and authenticate a message from two parts and two distinct keys."""
    try:
        return unseal(combine(tuple(parts)), tuple(keys))
    except (ValueError, InvalidTag) as exc:
        raise XsiarError("Recovery failed. Check both keys and both parts.") from exc


def repair(parts: Sequence[bytes]) -> bytes:
    """Recreate the absent part. Only verifies public consistency, never sender identity."""
    pair = tuple(parts)
    packet = combine(pair)
    # Known distinct indices in {0, 1, 2} sum with the missing one to three.
    return split(packet)[3 - pair[0][8] - pair[1][8]]


def verify(parts: Sequence[bytes], keys: Sequence[Private]) -> int:
    """Check decryption and return the plaintext length. No plaintext is written."""
    return len(decrypt(parts, keys))
