"""XSIAR portable message API. Standard primitives are supplied by cryptography."""

from collections.abc import Sequence

from . import core
from .errors import fail, require
from .format import HeaderInfo
from .keys import HybridPrivateKey, HybridPublicKey
from .sign import HybridSigningKey, HybridVerifyKey
from .suites import Suite


def _snapshot(value: bytes | memoryview) -> bytes:
    """Take an immutable snapshot. Caller storage cannot be cleared here."""
    require(isinstance(value, (bytes, memoryview)))
    try:
        return bytes(value)
    except (TypeError, ValueError):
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
    """Seal a message for all recipients. Authenticate their keys separately."""
    try:
        return core.encrypt(
            _snapshot(data),
            recipients,
            signer=signer,
            suite=suite,
            context=context,
            pad=pad,
            allow_unsigned=allow_unsigned,
            passphrase=passphrase,
        )
    except (ValueError, AttributeError, TypeError):
        fail()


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
    """Bind the caller's record context. This cannot enforce version progression."""
    try:
        return core.encrypt_record(
            _snapshot(data),
            recipients,
            signer=signer,
            suite=suite,
            context=context,
            pad=pad,
            passphrase=passphrase,
        )
    except (ValueError, AttributeError, TypeError):
        fail()


def inspect(packet: bytes | memoryview) -> HeaderInfo:
    """Read untrusted metadata. Never infer authenticity from inspection."""
    return core.inspect(_snapshot(packet))


def verify(
    packet: bytes | memoryview,
    trusted_signers: Sequence[HybridVerifyKey],
    *,
    context: bytes | None = None,
    allow_unsigned: bool = False,
) -> HeaderInfo:
    """Check both signatures on a signed packet. Does not establish key possession."""
    try:
        return core.verify(
            _snapshot(packet), trusted_signers, context=context, allow_unsigned=allow_unsigned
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
    """Require the full set. The caller supplies the trust anchors."""
    return core.decrypt(
        _snapshot(packet),
        keys,
        trusted_signers=trusted_signers,
        context=context,
        allow_unsigned=allow_unsigned,
        passphrase=passphrase,
    )


def decrypt_record(
    packet: bytes | memoryview,
    keys: Sequence[HybridPrivateKey],
    *,
    context: bytes,
    trusted_signers: Sequence[HybridVerifyKey],
    passphrase: str | None = None,
) -> bytes:
    """Require matching context and keys. The caller controls replay policy."""
    return core.decrypt_record(
        _snapshot(packet),
        keys,
        context=context,
        trusted_signers=trusted_signers,
        passphrase=passphrase,
    )
