"""Packet-specific cooperation. A trusted combiner sees every contribution."""

from collections.abc import Sequence
from hashlib import sha256
from secrets import compare_digest, token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import kem
from .core import _committed, _context, _payload, verify
from .errors import fail, require
from .format import parse
from .kdf import derive
from .keys import HybridPrivateKey, HybridPublicKey
from .memory import temporary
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
    info = verify(packet, trusted_signers, context=context)
    require(info.flags & 3 == 0)
    f, _, _ = parse(packet)
    fp = key.public_key().fingerprint(info.suite)
    require(fp in info.fingerprints)
    with temporary() as work:
        secret = kem.decapsulate(key, f.prefix, f.exchanges[info.fingerprints.index(fp)], work)
        head = (
            b"XS-CTR03"
            + sha256(packet).digest()
            + fp
            + combiner.fingerprint(info.suite)
            + token_bytes(12)
        )
        ct, shared = kem.encapsulate(combiner, head, work)
        k = derive(shared, sha256(head).digest(), b"contribution", work)
        return head + ct + ChaCha20Poly1305(k).encrypt(head[-12:], secret, head + ct)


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
    info = verify(packet, trusted_signers, context=context)
    require(info.flags & 3 == 0 and len(contributions) == info.recipient_count)
    f, body, _ = parse(packet)
    prefix = b"XS-CTR03" + sha256(packet).digest()
    dest = combiner_key.public_key().fingerprint(info.suite)
    with temporary() as active:
        with temporary() as parts:
            items = {}
            for blob in contributions:
                require(isinstance(blob, bytes) and len(blob) == 116 + 1600 + 48)
                fp = blob[40:72]
                require(
                    fp in info.fingerprints
                    and fp not in items
                    and compare_digest(blob[:104], prefix + fp + dest)
                )
                head = blob[:116]
                with temporary() as work:
                    shared = kem.decapsulate(combiner_key, head, blob[116:-48], work)
                    k = derive(shared, sha256(head).digest(), b"contribution", work)
                    try:
                        secret = parts.new(32)
                        require(
                            ChaCha20Poly1305(k).decrypt_into(
                                head[-12:], blob[-48:], blob[:-48], secret
                            )
                            == 32
                        )
                        items[fp] = secret
                    except InvalidTag:
                        fail()
            payload_key = _committed(f, [items[fp] for fp in info.fingerprints], passphrase, active)
        return _payload(f, payload_key, body, _context(context))
