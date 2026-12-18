"""Independent implementation of the Scuttle v0 single-field format. See docs/CAPTURE.md."""

from dataclasses import dataclass
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from . import hybrid
from .errors import XsiarError
from .xcqe import LIMIT

FIELDS = (
    "request_body",
    "response_body",
    "error_message",
    "request_headers",
    "response_headers",
)
FAIL = "Cannot authenticate or decode this field."


@dataclass(frozen=True)
class Binding:
    schema_version: int
    epoch_id: str
    leaf_id: str
    workspace_id: int
    user_id: int
    request_id: str

    def aad(self, field, authenticated):
        if field not in FIELDS:
            raise XsiarError("Unknown field.")
        for i in (self.schema_version, self.workspace_id, self.user_id):
            if type(i) is not int or not -(2**63) <= i < 2**63:
                raise XsiarError("Expected signed 64-bit identifiers.")
        for v in (self.epoch_id, self.leaf_id, self.request_id):
            if not isinstance(v, str) or len(v) > 4096 or len(v.encode()) > 4096:
                raise XsiarError("Invalid binding.")
        if not 1 <= len(self.leaf_id.encode()) <= 256:
            raise XsiarError("Invalid leaf ID.")
        prefix = "orca/rlog/v1/auth" if authenticated else "orca/rlog/v1"
        parts = (
            prefix,
            str(self.schema_version),
            self.epoch_id,
            self.leaf_id,
            str(self.workspace_id),
            str(self.user_id),
            self.request_id,
            field,
        )
        return b"".join(len(x).to_bytes(4, "big") + x for x in (p.encode() for p in parts))


@dataclass(frozen=True)
class Record:
    kem_key_id: str
    sealed_leaf: bytes
    ciphertext: bytes


def _limits(limit, auth_key):
    if type(limit) is not int or not 1 <= limit <= LIMIT:
        raise XsiarError("Set a limit from one byte through 16 MiB.")
    if auth_key is not None and (
        not isinstance(auth_key, bytes) or len(auth_key) != 32 or auth_key == bytes(32)
    ):
        raise XsiarError("Expected a separate random 32-byte authentication key.")
    try:
        import zstandard
    except ImportError as exc:
        raise XsiarError("Install the capture extra for zstandard.") from exc
    return zstandard


def _derive(leaf, aad, auth):
    opts = dict(algorithm=hashes.SHA256(), length=32, info=aad)
    kdf = HKDF(salt=auth, **opts) if auth is not None else HKDFExpand(**opts)
    return kdf.derive(leaf)


def _stored(data):
    total = len(data)
    result = bytearray(b"\x28\xb5\x2f\xfd\xa0" + total.to_bytes(4, "little"))
    for n in range(0, max(1, total), 131072):
        part = data[n : n + 131072]
        result += ((len(part) << 3) | int(n + len(part) == total)).to_bytes(3, "little") + part
    return bytes(result)


def _info(binding):
    return b"orca/rlog/leaf/v1|" + binding.leaf_id.encode()


def seal_field(data, public, binding, field, *, auth_key, compress=False, limit=1 << 20):
    """Create a self-contained field. Explicit auth_key=None accepts unsigned writes."""
    z = _limits(limit, auth_key)
    if (
        not isinstance(data, bytes)
        or len(data) > limit
        or not isinstance(binding, Binding)
        or not binding.request_id
    ):
        raise XsiarError("Invalid field size or missing record ID.")
    aad = binding.aad(field, auth_key is not None)
    leaf = token_bytes(32)
    wrapped = hybrid.wrap(public, leaf, _info(binding))
    packed = z.ZstdCompressor().compress(data) if compress else _stored(data)
    nonce = token_bytes(12)
    blob = nonce + AESGCM(_derive(leaf, aad, auth_key)).encrypt(nonce, packed, aad)
    return Record(hybrid.fingerprint(public)[:16], wrapped, blob)


class Reader:
    """Local read-only generations. Never try a different authentication policy."""

    def __init__(self, seeds, *, auth_key, allow_unstamped=False, limit=1 << 20):
        self.z = _limits(limit, auth_key)
        self.limit = limit
        self.auth_key = auth_key
        self.allow_unstamped = allow_unstamped
        self._seeds = {}
        for seed in seeds:
            kid = hybrid.fingerprint(hybrid.public(seed))[:16]
            if kid in self._seeds or len(self._seeds) >= 32:
                raise XsiarError("Duplicate or excessive key generations.")
            self._seeds[kid] = seed
        if not self._seeds:
            raise XsiarError("At least one reader key is required.")

    def open_field(self, record, binding, field):
        if not isinstance(record, Record) or not isinstance(binding, Binding):
            raise XsiarError(FAIL)
        aad = binding.aad(field, self.auth_key is not None)
        blob = record.ciphertext
        if (
            not isinstance(blob, bytes)
            or not 28 <= len(blob) <= self.limit + 65536
            or not isinstance(record.sealed_leaf, bytes)
            or len(record.sealed_leaf) != hybrid.WRAP_SIZE
            or not isinstance(record.kem_key_id, str)
        ):
            raise XsiarError(FAIL)
        if record.kem_key_id in self._seeds:
            seeds = [self._seeds[record.kem_key_id]]
        elif record.kem_key_id == "" and self.allow_unstamped:
            seeds = self._seeds.values()
        else:
            raise XsiarError(FAIL)
        for seed in seeds:
            try:
                leaf = hybrid.unwrap(seed, record.sealed_leaf, _info(binding))
                break
            except XsiarError:
                continue
        else:
            raise XsiarError(FAIL)
        try:
            packed = AESGCM(_derive(leaf, aad, self.auth_key)).decrypt(
                blob[:12], blob[12:], aad
            )
            if not packed.startswith(b"\x28\xb5\x2f\xfd"):
                raise ValueError
            meta = self.z.get_frame_parameters(packed)
            bound = min(LIMIT, 1 << (max(2 * self.limit, 65536) - 1).bit_length())
            if meta.window_size > bound or (
                meta.content_size != self.z.CONTENTSIZE_UNKNOWN
                and meta.content_size > self.limit
            ):
                raise ValueError
            data = self.z.ZstdDecompressor(max_window_size=bound).decompress(
                packed, max_output_size=self.limit, allow_extra_data=False
            )
            if len(data) > self.limit:
                raise ValueError
            return data
        except (InvalidTag, ValueError, self.z.ZstdError) as exc:
            raise XsiarError(FAIL) from exc
