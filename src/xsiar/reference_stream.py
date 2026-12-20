"""Signed streams. Use private staging for output until the call succeeds."""

from collections.abc import Sequence
from hashlib import sha256, sha512
from tempfile import TemporaryFile
from typing import BinaryIO

from cryptography.exceptions import InvalidTag

from .aead import CHUNK, cipher, pad_data, padded_size, unpad
from .core import _check, _context, _open_key, _prepare
from .errors import fail, require
from .format import (
    ENTRY,
    PADDED,
    SIGNED,
    STREAM,
    Frame,
    HeaderInfo,
    parse_start,
    prefix_len,
    trailer,
)
from .keys import HybridPrivateKey, HybridPublicKey
from .memory import temporary
from .sign import SIG_LEN, HybridSigningKey, HybridVerifyKey
from .suites import Suite


def _nonce(f: Frame, i: int) -> bytes:
    """Separate chunk nonces within one packet. Does not permit key reuse."""
    return (int.from_bytes(f.info.nonce, "big") ^ i).to_bytes(12, "big")


def _read(src: BinaryIO, n: int) -> bytes:
    """Read exactly a bounded block from a blocking file. No retry on EOF."""
    block = src.read(n)
    require(len(block) == n)
    return block


def _length(n: int, pad: bool) -> int:
    """Count ciphertext bytes. Does not read or authenticate file contents."""
    require(n >= 0)
    full, tail = divmod(n, CHUNK)
    size = full * CHUNK + padded_size(tail, True) if pad else n
    return size + max(1, (size + CHUNK - 1) // CHUNK) * 16


def seal_stream(
    src: BinaryIO,
    dst: BinaryIO,
    n: int,
    recipients: Sequence[HybridPublicKey],
    *,
    signer: HybridSigningKey,
    suite: Suite = Suite.DEFAULT,
    pad: bool = True,
    context: bytes | None = None,
    passphrase: str | None = None,
) -> None:
    """Encrypt a bounded file in chunks. Caller handles atomic publication."""
    c = _context(context)
    with temporary() as active:
        f, key = _prepare(
            recipients,
            signer,
            suite,
            STREAM | (PADDED if pad else 0),
            _length(n, pad),
            False,
            passphrase,
            active,
        )
        box = cipher(suite, key)
        dst.write(f.start)
        h = sha512(f.start)
        i = 0
        remaining = n
        while True:
            if remaining >= CHUNK:
                block = _read(src, CHUNK)
                remaining -= CHUNK
                last = not pad and remaining == 0
                tail = b""
            else:
                block = _read(src, remaining)
                if pad:
                    block = pad_data(block, True)
                block, tail = block[:CHUNK], block[CHUNK:]
                last = not tail
            for part, final in ((block, last), (tail, True)) if tail else ((block, last),):
                ct = box.encrypt(_nonce(f, i), part, f.header + c + bytes([final]))
                dst.write(ct)
                h.update(ct)
                i += 1
            if last or tail:
                break
        require(not src.read(1))
    h.update(sha256(c).digest())
    sig = signer.sign(b"XSIAR/v3/sig" + h.digest())
    dst.write(len(sig).to_bytes(2, "big") + sig)


def _frame(src: BinaryIO) -> Frame:
    """Read bounded public metadata only. No sender verification."""
    first = _read(src, 57)
    f = parse_start(
        first + _read(src, prefix_len(first) - 57 + ENTRY * first[12] + 40), stream=True
    )
    require(bool(f.info.flags & SIGNED))
    return f


def inspect_stream(src: BinaryIO) -> HeaderInfo:
    """Check structural length on a seekable file. Metadata is untrusted."""
    f = _frame(src)
    src.seek(f.info.ciphertext_len, 1)
    trailer(src.read(SIG_LEN + 3), f.info.flags)
    return f.info


def _authenticate(
    src: BinaryIO, trust: Sequence[HybridVerifyKey], c: bytes, copy: BinaryIO | None
) -> Frame:
    """Verify an entire stream before any decapsulation. Does not check AEAD."""
    f = _frame(src)
    h = sha512(f.start)
    left = f.info.ciphertext_len
    while left:
        block = _read(src, min(left, CHUNK + 16))
        h.update(block)
        if copy is not None:
            copy.write(block)
        left -= len(block)
    h.update(sha256(c).digest())
    sig = trailer(src.read(SIG_LEN + 3), f.info.flags)
    _check(f, sig, trust, b"XSIAR/v3/sig" + h.digest(), False)
    return f


def verify_stream(
    src: BinaryIO, trust: Sequence[HybridVerifyKey], *, context: bytes | None = None
) -> HeaderInfo:
    """Verify both signatures. Does not release plaintext."""
    return _authenticate(src, trust, _context(context), None).info


def open_stream(
    src: BinaryIO,
    dst: BinaryIO,
    keys: Sequence[HybridPrivateKey],
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes | None = None,
    passphrase: str | None = None,
) -> None:
    """Verify immutable ciphertext then decrypt privately. Caller publishes only on success."""
    c = _context(context)
    with TemporaryFile() as snapshot, temporary() as active:
        f = _authenticate(src, trusted_signers, c, snapshot)
        box = cipher(f.info.suite, _open_key(f, keys, passphrase, active))
        snapshot.seek(0)
        left = f.info.ciphertext_len
        i = 0
        pending = b""
        while left:
            ct = _read(snapshot, min(CHUNK + 16, left))
            left -= len(ct)
            try:
                block = box.decrypt(_nonce(f, i), ct, f.header + c + bytes([left == 0]))
            except InvalidTag:
                fail()
            if not left and f.info.flags & PADDED:
                block = unpad(pending + block, True)
            if left == 24 and f.info.flags & PADDED:
                pending = block
            else:
                dst.write(block)
            i += 1
