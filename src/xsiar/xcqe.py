"""XSIAR Core Encryption v3 for application records. Uses the installed native core."""

from collections.abc import Sequence
from dataclasses import dataclass
from secrets import compare_digest

from .api import decrypt, decrypt_record, encrypt, encrypt_record, inspect, verify
from .errors import XsiarError, require
from .keys import HybridPrivateKey, HybridPublicKey, generate_keypair
from .lifecycle import read_bundle, revocations
from .sign import HybridSigningKey, HybridVerifyKey, generate_signing_key
from .stream import open_stream, seal_stream, verify_stream
from .suites import Suite

__all__ = [
    "Binding",
    "Writer",
    "Reader",
    "XsiarError",
    "Suite",
    "encrypt",
    "decrypt",
    "encrypt_record",
    "decrypt_record",
    "inspect",
    "verify",
    "seal_stream",
    "open_stream",
    "verify_stream",
    "generate_keypair",
    "generate_signing_key",
]


@dataclass(frozen=True, slots=True)
class Binding:
    """Identify one version of one application field. The application prevents rollback."""

    tenant: str
    table: str
    row: str
    field: str
    version: int

    def encode(self) -> bytes:
        """Length-prefix UTF-8 fields without normalization. No database lookup."""
        out = bytearray(b"XSIAR/v3/field\0")
        for part in (self.tenant, self.table, self.row, self.field):
            require(isinstance(part, str) and 0 < len(part) <= 4096)
            raw = part.encode("utf-8", "surrogatepass")
            require(len(raw) <= 16000 and not any(0xD800 <= ord(c) <= 0xDFFF for c in part))
            out += len(raw).to_bytes(2, "big") + raw
        require(type(self.version) is int and 0 <= self.version < 2**64)
        return bytes(out) + self.version.to_bytes(8, "big")


@dataclass(frozen=True, slots=True, repr=False)
class Writer:
    """Write-only application capability. Does not hold decryption credentials."""

    signer: HybridSigningKey
    recipients: Sequence[bytes]
    owners: Sequence[HybridVerifyKey]
    suite: Suite = Suite.DEFAULT
    lists: Sequence[bytes] = ()

    def public_keys(self) -> list[HybridPublicKey]:
        """Validate signed bundles and expiry each time. Caller supplies current revocations."""
        require(2 <= len(self.recipients) <= 32 and bool(self.owners))
        revoked: set[bytes] = set()
        for statement in self.lists:
            anchors = [o for o in self.owners if compare_digest(o.fingerprint(), statement[8:40])]
            require(len(anchors) == 1)
            revoked.update(revocations(statement, anchors[0]))
        keys = []
        for raw in self.recipients:
            b = read_bundle(raw)
            require(
                b.suite == self.suite
                and any(
                    compare_digest(b.owner.export_public(), o.export_public()) for o in self.owners
                )
            )
            keys.append(b.active(frozenset(revoked)))
        return keys

    def seal(self, data: bytes, location: Binding, *, passphrase: str | None = None) -> bytes:
        """Sign and seal one field. No automatic plaintext persistence."""
        return encrypt_record(
            data,
            self.public_keys(),
            signer=self.signer,
            suite=self.suite,
            context=location.encode(),
            passphrase=passphrase,
        )


@dataclass(frozen=True, slots=True, repr=False)
class Reader:
    """Read capability. Its process must protect all supplied key handles."""

    keys: Sequence[HybridPrivateKey]
    trusted_signers: Sequence[HybridVerifyKey]

    def open(self, packet: bytes, location: Binding, *, passphrase: str | None = None) -> bytes:
        """Open only at the same field location. The location must come from trusted state."""
        return decrypt_record(
            packet,
            self.keys,
            trusted_signers=self.trusted_signers,
            context=location.encode(),
            passphrase=passphrase,
        )
