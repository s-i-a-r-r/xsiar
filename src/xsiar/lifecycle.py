"""Signed, canonical recipient bundles and local revocation snapshots. No network time."""

from dataclasses import dataclass
from datetime import UTC, datetime
from secrets import compare_digest, token_bytes
from time import time

from .errors import fail, require
from .keys import HybridPublicKey
from .sign import SIG_LEN, HybridSigningKey, HybridVerifyKey
from .suites import Suite

MAGIC = b"XS-BND03"
REV = b"XS-REV03"
MAX_TIME = 253402300799
DURATIONS = ("never", "1h", "1d", "7d", "30d", "90d", "180d", "365d", "730d")


def expiry(spec: str, now: int) -> int:
    """Resolve a UTC expiry for new seals. No deletion or online revocation."""
    if spec == "never":
        return 0
    if spec in DURATIONS:
        end = now + int(spec[:-1]) * (3600 if spec.endswith("h") else 86400)
    else:
        try:
            stamp = datetime.strptime(spec, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            require(stamp.isoformat().replace("+00:00", "Z") == spec)
            end = int(stamp.timestamp())
        except (ValueError, OverflowError, OSError):
            fail()
    require(now < end <= MAX_TIME)
    return end


def _text(value: str) -> bytes:
    """Reject ambiguous printable labels. Does not establish identity."""
    require(value.isprintable() and value.strip() == value and 1 <= len(value.encode()) <= 255)
    return bytes([len(value.encode())]) + value.encode()


def _stamp(n: int) -> bytes:
    """Encode UTC seconds with a bounded range. No trusted clock."""
    require(0 <= n <= MAX_TIME)
    return n.to_bytes(8, "big")


@dataclass(frozen=True, slots=True)
class Bundle:
    key_id: bytes
    suite: Suite
    kind: int
    label: str
    created: int
    until: int
    previous: bytes
    public: HybridPublicKey
    owner: HybridVerifyKey

    @property
    def fp(self) -> bytes:
        """Return the signed suite-specific identity. No revocation check."""
        return self.public.fingerprint(self.suite)

    def body(self) -> bytes:
        """Encode canonical public metadata. No signature or clock check."""
        require(
            len(self.key_id) == 16
            and self.kind in (1, 2, 3)
            and len(self.previous) == 32
            and self.fp != self.previous
        )
        require(self.created > 0 and (self.until == 0 or self.until > self.created))
        return (
            MAGIC
            + b"\x01"
            + self.key_id
            + self.suite.wire()
            + bytes([self.kind])
            + _stamp(self.created)
            + _stamp(self.until)
            + self.previous
            + self.fp
            + self.public.export_public()
            + self.owner.export_public()
            + _text(self.label)
        )

    def active(
        self,
        revoked: frozenset[bytes] = frozenset(),
        *,
        allow_expired: bool = False,
        now: int | None = None,
    ) -> HybridPublicKey:
        """Enforce local policy for new packets. Expiry never recalls a packet."""
        clock = int(time()) if now is None else now
        require(
            self.fp not in revoked
            and (
                allow_expired or (clock >= self.created and (not self.until or clock < self.until))
            )
        )
        return self.public


def issue(
    public: HybridPublicKey,
    signer: HybridSigningKey,
    label: str,
    *,
    duration: str = "never",
    kind: int = 1,
    suite: Suite = Suite.DEFAULT,
    key_id: bytes | None = None,
    previous: Bundle | None = None,
) -> bytes:
    """Sign a new identity or link a rotation. Does not change old ciphertexts."""
    now = int(time())
    if previous is not None:
        require(
            previous.owner.fingerprint() == signer.public_key().fingerprint()
            and previous.public.export_public() != public.export_public()
            and previous.created <= now
        )
    bundle = Bundle(
        token_bytes(16) if key_id is None else key_id,
        suite,
        kind,
        label,
        now,
        expiry(duration, now),
        previous.fp if previous else bytes(32),
        public,
        signer.public_key(),
    )
    body = bundle.body()
    return body + signer.sign(b"XSIAR/v3/bundle" + body)


def read_bundle(data: bytes, owner: HybridVerifyKey | None = None) -> Bundle:
    """Verify canonical metadata. Without a pinned owner this only checks self-consistency."""
    require(
        isinstance(data, bytes)
        and 3694 + SIG_LEN <= len(data) <= 3948 + SIG_LEN
        and data[:9] == MAGIC + b"\1"
    )
    body = data[:-SIG_LEN]
    embedded = HybridVerifyKey.load(data[1708:3692])
    if owner is not None:
        require(compare_digest(embedded.fingerprint(), owner.fingerprint()))
    embedded.verify(data[-SIG_LEN:], b"XSIAR/v3/bundle" + body)
    try:
        bundle = Bundle(
            data[9:25],
            Suite.read(data[25:27]),
            data[27],
            body[3693:].decode(),
            int.from_bytes(data[28:36], "big"),
            int.from_bytes(data[36:44], "big"),
            data[44:76],
            HybridPublicKey.load(data[108:1708]),
            embedded,
        )
        require(compare_digest(body, bundle.body()))
        return bundle
    except (ValueError, UnicodeError):
        fail()


def revoke(
    bundle: Bundle, signer: HybridSigningKey, reason: str, old: bytes | None = None
) -> bytes:
    """Sign a superseding local list. Distribution and freshness remain external."""
    owner = signer.public_key()
    require(compare_digest(bundle.owner.fingerprint(), owner.fingerprint()))
    now = int(time())
    require(bundle.created <= now)
    if old is not None:
        require(bundle.fp not in revocations(old, owner))
    body = (
        (REV + owner.fingerprint() if old is None else old[:-SIG_LEN])
        + bundle.fp
        + _stamp(now)
        + _text(reason)
    )
    require(len(body) + SIG_LEN <= 1048576)
    return body + signer.sign(b"XSIAR/v3/revocations" + body)


def revocations(data: bytes, owner: HybridVerifyKey) -> frozenset[bytes]:
    """Verify a complete signed snapshot. Cannot recognize a stale valid copy."""
    require(
        isinstance(data, bytes)
        and SIG_LEN + 82 <= len(data) <= 1048576
        and data[:40] == REV + owner.fingerprint()
    )
    body = data[:-SIG_LEN]
    owner.verify(data[-SIG_LEN:], b"XSIAR/v3/revocations" + body)
    pos = 40
    result = set()
    while pos < len(body):
        require(pos + 41 <= len(body))
        fp = body[pos : pos + 32]
        require(
            fp not in result and 0 < int.from_bytes(body[pos + 32 : pos + 40], "big") <= MAX_TIME
        )
        result.add(fp)
        end = pos + 41 + body[pos + 40]
        try:
            require(
                end <= len(body) and _text(body[pos + 41 : end].decode()) == body[pos + 40 : end]
            )
        except UnicodeError:
            fail()
        pos = end
    return frozenset(result)
