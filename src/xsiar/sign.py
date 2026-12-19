"""ML-DSA-65 and Ed25519, both required. Trust is an external input."""

from dataclasses import dataclass
from hashlib import sha256
from secrets import compare_digest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as EPriv
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as EPub
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as DPriv
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey as DPub

from .errors import fail, require

SIG_LEN = 3373


@dataclass(frozen=True, slots=True, repr=False)
class HybridVerifyKey:
    d: DPub
    e: EPub

    def export_public(self) -> bytes:
        """Serialize both verification halves. No trust decision."""
        return self.d.public_bytes_raw() + self.e.public_bytes_raw()

    def fingerprint(self) -> bytes:
        """Identify the verification pair. A digest alone does not pin it."""
        return sha256(self.export_public()).digest()

    @classmethod
    def load(cls, raw: bytes) -> "HybridVerifyKey":
        """Check public lengths. Trust requires an independent channel."""
        require(len(raw) == 1984)
        try:
            return cls(DPub.from_public_bytes(raw[:1952]), EPub.from_public_bytes(raw[1952:]))
        except ValueError:
            fail()

    def verify(self, signature: bytes, statement: bytes) -> None:
        """Require both signatures on one statement. Does not decrypt."""
        require(len(signature) == SIG_LEN)
        try:
            self.e.verify(signature[-64:], statement)
            self.d.verify(signature[:-64], statement)
        except (ValueError, InvalidSignature):
            fail()


@dataclass(frozen=True, slots=True, repr=False)
class HybridSigningKey:
    _d: DPriv
    _e: EPriv

    def public_key(self) -> HybridVerifyKey:
        """Return public halves without certifying the sender."""
        return HybridVerifyKey(self._d.public_key(), self._e.public_key())

    def export_public(self) -> bytes:
        """Export only public bytes. No assurance of key ownership."""
        return self.public_key().export_public()

    def sign(self, statement: bytes) -> bytes:
        """Sign both halves. Caller supplies domain separation."""
        return self._d.sign(statement) + self._e.sign(statement)


def generate_signing_key() -> HybridSigningKey:
    """Generate two signing keys. No storage or certification."""
    return HybridSigningKey(DPriv.generate(), EPriv.generate())


def check(
    trusted: list[HybridVerifyKey], fingerprint: bytes, signature: bytes, statement: bytes
) -> None:
    """Check a pinned signer and both signatures. Does not validate payload."""
    for key in trusted:
        if compare_digest(key.fingerprint(), fingerprint):
            key.verify(signature, statement)
            return
    fail()
