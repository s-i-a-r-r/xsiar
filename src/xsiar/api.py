"""Public small-packet interface. No silent fallback if the native module is absent."""

import warnings
from collections.abc import Sequence

from . import _native
from .core import _context, _unsigned
from .errors import fail, require
from .format import RECORD, SIGNED, HeaderInfo, parse
from .keys import HybridPrivateKey, HybridPublicKey
from .sign import HybridSigningKey, HybridVerifyKey
from .suites import Suite


def _bytes(value: bytes | memoryview) -> bytes:
    """Snapshot mutable views. This cannot wipe the caller's memory."""
    require(isinstance(value, (bytes, memoryview)))
    return bytes(value)


def _encrypt(
    data: bytes | memoryview,
    recipients: Sequence[HybridPublicKey],
    signer: HybridSigningKey | None,
    suite: Suite,
    context: bytes | None,
    pad: bool,
    allow: bool,
    record: bool,
    password: str | None,
) -> bytes:
    """Use the native signed protocol. Caller authenticates recipient bundles."""
    if password is not None and len(password) < 15:
        warnings.warn(
            "Short passphrase. Use at least 15 random characters.", UserWarning, stacklevel=2
        )
    if signer is None:
        _unsigned(allow and not record)
    require(isinstance(suite, Suite) and 2 <= len(recipients) <= 32)
    try:
        key = (
            _native.Signer(signer._d.private_bytes_raw() + signer._e.private_bytes_raw())
            if signer
            else None
        )
        return _native.seal(
            _bytes(data),
            [p.export_public() for p in recipients],
            key,
            (suite.value, record, pad, allow),
            _context(context, record),
            password,
        )
    except (ValueError, AttributeError, TypeError):
        fail()


def encrypt(
    data: bytes | memoryview,
    recipients: Sequence[HybridPublicKey],
    *,
    signer: HybridSigningKey | None = None,
    suite: Suite = Suite.DEFAULT,
    context: bytes | None = None,
    pad: bool = True,
    allow_unsigned: bool = False,
    passphrase: str | None = None,
) -> bytes:
    """Seal one message. No external trust or lifecycle lookup."""
    return _encrypt(
        data, recipients, signer, suite, context, pad, allow_unsigned, False, passphrase
    )


def encrypt_record(
    data: bytes | memoryview,
    recipients: Sequence[HybridPublicKey],
    *,
    context: bytes,
    signer: HybridSigningKey,
    suite: Suite = Suite.DEFAULT,
    pad: bool = True,
    passphrase: str | None = None,
) -> bytes:
    """Bind a record to external context. No transaction or replay guarantee."""
    return _encrypt(data, recipients, signer, suite, context, pad, False, True, passphrase)


def inspect(packet: bytes | memoryview) -> HeaderInfo:
    """Check both parser implementations. Output is unauthenticated."""
    try:
        raw = _bytes(packet)
        info = parse(raw)[0].info
        require(_native.inspect(raw) == info.recipient_count)
        return info
    except (ValueError, TypeError):
        fail()


def verify(
    packet: bytes | memoryview,
    trusted_signers: Sequence[HybridVerifyKey],
    *,
    context: bytes | None = None,
    allow_unsigned: bool = False,
) -> HeaderInfo:
    """Verify the pinned sender. Does not validate recipient possession."""
    raw = _bytes(packet)
    f = inspect(raw)
    if not f.flags & SIGNED:
        _unsigned(allow_unsigned)
    try:
        require(
            _native.verify(
                raw,
                [k.export_public() for k in trusted_signers],
                _context(context, bool(f.flags & RECORD)),
                allow_unsigned,
            )
            == f.recipient_count
        )
        return f
    except (ValueError, AttributeError, TypeError):
        fail()


def _open(
    packet: bytes | memoryview,
    keys: Sequence[HybridPrivateKey],
    trust: Sequence[HybridVerifyKey],
    context: bytes | None,
    allow: bool,
    record: bool,
    password: str | None,
) -> bytes:
    """Use opaque native handles. Caller still controls Python seed objects."""
    try:
        raw = _bytes(packet)
        info = verify(raw, trust, context=context, allow_unsigned=allow)
        require(info.recipient_count == len(keys))
        handles = [
            _native.Recipient(k._m.private_bytes_raw() + k._x.private_bytes_raw()) for k in keys
        ]
        return _native.open(
            raw,
            handles,
            [k.export_public() for k in trust],
            _context(context, record),
            (record, allow),
            password,
        )
    except (ValueError, AttributeError, TypeError):
        fail()


def decrypt(
    packet: bytes | memoryview,
    keys: Sequence[HybridPrivateKey],
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes | None = None,
    allow_unsigned: bool = False,
    passphrase: str | None = None,
) -> bytes:
    """Open a small packet. No partial decryption or automatic signer discovery."""
    return _open(packet, keys, trusted_signers, context, allow_unsigned, False, passphrase)


def decrypt_record(
    packet: bytes | memoryview,
    keys: Sequence[HybridPrivateKey],
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes,
    passphrase: str | None = None,
) -> bytes:
    """Authenticate a record. Does not reconstruct context."""
    return _open(packet, keys, trusted_signers, context, False, True, passphrase)
