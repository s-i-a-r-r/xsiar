"""Opaque recipient key handles. Python cannot guarantee erasure."""

from dataclasses import dataclass
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey as MPriv
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey as MPub
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as XPriv
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey as XPub

from .errors import fail, require
from .suites import Suite


@dataclass(frozen=True, slots=True, repr=False)
class HybridPublicKey:
    m: MPub
    x: XPub

    def export_public(self) -> bytes:
        """Serialize both public halves without proof of ownership."""
        return self.m.public_bytes_raw() + self.x.public_bytes_raw()

    def fingerprint(self, suite: Suite = Suite.DEFAULT) -> bytes:
        """Bind both public halves to the suite. Does not establish trust."""
        return sha256(suite.wire() + self.export_public()).digest()

    @classmethod
    def load(cls, raw: bytes) -> "HybridPublicKey":
        """Validate canonical key encodings. Agreement checks the actual shared secret."""
        require(len(raw) == 1600 and int.from_bytes(raw[-32:], "little") < 2**255 - 19)
        try:
            return cls(MPub.from_public_bytes(raw[:1568]), XPub.from_public_bytes(raw[1568:]))
        except ValueError:
            fail()


@dataclass(frozen=True, slots=True, repr=False)
class HybridPrivateKey:
    _m: MPriv
    _x: XPriv

    @classmethod
    def _from_seed(cls, seed: bytes | bytearray) -> "HybridPrivateKey":
        """Import 96 bytes from a protected source. Does not check entropy."""
        require(len(seed) == 96)
        with memoryview(seed) as view:
            return cls(MPriv.from_seed_bytes(view[:64]), XPriv.from_private_bytes(view[64:]))

    def public_key(self) -> HybridPublicKey:
        """Return the matching public halves without exporting private bytes."""
        return HybridPublicKey(self._m.public_key(), self._x.public_key())

    def export_public(self) -> bytes:
        """Export public bytes only. Does not sign a bundle."""
        return self.public_key().export_public()


def generate_keypair() -> HybridPrivateKey:
    """Generate an independent hybrid identity. No persistent storage."""
    return HybridPrivateKey(MPriv.generate(), XPriv.generate())
