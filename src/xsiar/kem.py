"""Hybrid per-recipient exchange. No root key wrapping."""

from hashlib import sha256
from secrets import compare_digest

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as XPriv
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey as XPub

from .errors import fail, require
from .kdf import derive
from .keys import HybridPrivateKey, HybridPublicKey


def _combine(prefix: bytes, pk: HybridPublicKey, ct: bytes, m: bytes, x: bytes) -> bytes:
    """Bind both shared secrets and their transcripts. Does not sign the exchange."""
    require(not compare_digest(x, bytes(32)))
    return derive(m + x, sha256(prefix).digest(), b"hybrid" + ct + pk.export_public())


def encapsulate(pk: HybridPublicKey, prefix: bytes) -> tuple[bytes, bytes]:
    """Use fresh ephemeral keys. Does not establish recipient ownership."""
    try:
        ephemeral = XPriv.generate()
        m, c = pk.m.encapsulate()
        ct = c + ephemeral.public_key().public_bytes_raw()
        return ct, _combine(prefix, pk, ct, m, ephemeral.exchange(pk.x))
    except ValueError:
        fail()


def decapsulate(sk: HybridPrivateKey, prefix: bytes, ct: bytes) -> bytes:
    """Derive a contribution. The caller must authenticate the entire transcript first."""
    require(len(ct) == 1600 and int.from_bytes(ct[-32:], "little") < 2**255 - 19)
    try:
        return _combine(
            prefix,
            sk.public_key(),
            ct,
            sk._m.decapsulate(ct[:1568]),
            sk._x.exchange(XPub.from_public_bytes(ct[1568:])),
        )
    except ValueError:
        fail()
