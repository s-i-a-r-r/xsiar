"""Signed streams. Use private staging for output until the call succeeds."""

import warnings
from collections.abc import Sequence
from hashlib import sha256, sha512
from tempfile import TemporaryFile
from typing import BinaryIO

from . import _native
from .aead import CHUNK, pad_data, padded_size, unpad
from .core import _check, _context
from .errors import fail, require
from .format import (
    ENTRY,
    PADDED,
    SIGNED,
    Frame,
    HeaderInfo,
    parse_start,
    prefix_len,
    trailer,
)
from .keys import HybridPrivateKey, HybridPublicKey
from .sign import SIG_LEN, HybridSigningKey, HybridVerifyKey
from .suites import Suite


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
    if passphrase is not None and len(passphrase) < 15:
        warnings.warn(
            "Short passphrase. Use at least 15 random characters.", UserWarning, stacklevel=2
        )
    try:
        start, box = _native.Chunks.begin(
            [k.export_public() for k in recipients],
            _native.Signer(signer._d.private_bytes_raw() + signer._e.private_bytes_raw()),
            (suite.value, pad),
            c,
            passphrase,
            _length(n, pad),
        )
    except (ValueError, OverflowError):
        fail()
    dst.write(start)
    h = sha512(start)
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
        for part, _final in ((block, last), (tail, True)) if tail else ((block, last),):
            try:
                ct = box.step(part)
            except ValueError:
                fail()
            dst.write(ct)
            h.update(ct)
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
) -> tuple[Frame, bytes, bytes]:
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
    return f, sig, h.digest()


def verify_stream(
    src: BinaryIO, trust: Sequence[HybridVerifyKey], *, context: bytes | None = None
) -> HeaderInfo:
    """Verify both signatures. Does not release plaintext."""
    return _authenticate(src, trust, _context(context), None)[0].info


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
    with TemporaryFile() as snapshot:
        f, sig, digest = _authenticate(src, trusted_signers, c, snapshot)
        try:
            handles = [
                _native.Recipient(k._m.private_bytes_raw() + k._x.private_bytes_raw()) for k in keys
            ]
            box = _native.Chunks.verified(
                f.start,
                handles,
                [pk.export_public() for pk in trusted_signers],
                c,
                passphrase,
                (sig, digest),
            )
        except (ValueError, AttributeError, TypeError):
            fail()
        snapshot.seek(0)
        left = f.info.ciphertext_len
        pending = b""
        while left:
            ct = _read(snapshot, min(CHUNK + 16, left))
            left -= len(ct)
            try:
                block = box.step(ct)
            except ValueError:
                fail()
            if not left and f.info.flags & PADDED:
                block = unpad(pending + block, True)
            if left == 24 and f.info.flags & PADDED:
                pending = block
            else:
                dst.write(block)
