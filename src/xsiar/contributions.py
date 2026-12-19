"""Packet-specific cooperation. A trusted combiner sees every contribution."""

from collections.abc import Sequence

from . import _native
from .core import _context
from .errors import fail, require
from .keys import HybridPrivateKey, HybridPublicKey
from .sign import HybridVerifyKey


def contribute(
    packet: bytes,
    key: HybridPrivateKey,
    *,
    combiner: HybridPublicKey,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes | None = None,
) -> bytes:
    """Release one contribution only to the selected combiner. This is not MPC."""
    try:
        handle = _native.Recipient(key._m.private_bytes_raw() + key._x.private_bytes_raw())
        return _native.contribute(
            packet,
            handle,
            combiner.export_public(),
            [s.export_public() for s in trusted_signers],
            _context(context),
        )
    except (AttributeError, TypeError, ValueError):
        fail()


def combine_contributions(
    packet: bytes,
    contributions: Sequence[bytes],
    combiner_key: HybridPrivateKey,
    *,
    trusted_signers: Sequence[HybridVerifyKey],
    context: bytes | None = None,
    passphrase: str | None = None,
) -> bytes:
    """Check all packet-bound contributions. Does not keep them secret from the combiner."""
    require(
        2 <= len(contributions) <= 32
        and all(isinstance(c, bytes) and len(c) == 1764 for c in contributions)
    )
    try:
        handle = _native.Recipient(
            combiner_key._m.private_bytes_raw() + combiner_key._x.private_bytes_raw()
        )
        return _native.combine(
            packet,
            list(contributions),
            handle,
            [s.export_public() for s in trusted_signers],
            _context(context),
            passphrase,
        )
    except (AttributeError, TypeError, ValueError):
        fail()
