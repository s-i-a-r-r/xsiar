"""Strict v3 framing. Parsing establishes structure only."""

from dataclasses import dataclass

from .aead import CHUNK, LIMIT
from .errors import require
from .sign import SIG_LEN
from .suites import Suite

MAGIC = b"XSIAR03!\x03"
RECORD, STREAM, SIGNED, FACTOR, PADDED = 1, 2, 4, 8, 16
ENTRY = 1632
MAX_OVERHEAD = 80 + 32 * ENTRY + 42 + SIG_LEN + 16


@dataclass(frozen=True, slots=True)
class HeaderInfo:
    suite: Suite
    flags: int
    recipient_count: int
    nonce: bytes
    signer_fp: bytes
    fingerprints: tuple[bytes, ...]
    ciphertext_len: int


@dataclass(frozen=True, slots=True, repr=False)
class Frame:
    info: HeaderInfo
    prefix: bytes
    header: bytes
    exchanges: tuple[bytes, ...]
    commitment: bytes
    start: bytes


def prefix_len(raw: bytes) -> int:
    """Bound the prefix before reading further. Does not verify authenticity."""
    require(len(raw) >= 57 and raw[:9] == MAGIC and 2 <= raw[12] <= 32)
    flags = raw[11]
    require(flags < 32 and flags & 3 != 3 and bool(flags & SIGNED) == (raw[25:57] != bytes(32)))
    return 80 if flags & FACTOR else 57


def parse_start(raw: bytes, *, stream: bool = False) -> Frame:
    """Validate bounded lengths and canonical ordering. No allocation by claimed payload size."""
    pos = prefix_len(raw)
    suite = Suite.read(raw[9:11])
    flags, n = raw[11:13]
    end = pos + ENTRY * n
    require(len(raw) >= end + 40 and bool(flags & STREAM) == stream)
    if flags & FACTOR:
        require(
            65536 <= int.from_bytes(raw[73:77], "big") <= 262144
            and 3 <= raw[77] <= 6
            and 4 <= raw[78] <= 8
            and raw[79] == 0
        )
    length = int.from_bytes(raw[end + 32 : end + 40], "big")
    if stream:
        tail = (length - 1) % (CHUNK + 16) + 1
        require(16 <= length <= (CHUNK + 16) * 2**32 and tail >= 16)
        if flags & PADDED:
            require(tail >= 272 or (tail == 24 and length > CHUNK + 16))
        else:
            require(length == 16 or tail > 16)
    else:
        require((272 if flags & PADDED else 16) <= length <= LIMIT + 16)
    fps = tuple(raw[i : i + 32] for i in range(pos, end, ENTRY))
    require(all(a < b for a, b in zip(fps, fps[1:], strict=False)))
    ct = tuple(raw[i + 32 : i + ENTRY] for i in range(pos, end, ENTRY))
    info = HeaderInfo(suite, flags, n, raw[13:25], raw[25:57], fps, length)
    return Frame(info, raw[:pos], raw[:end], ct, raw[end : end + 32], raw[: end + 40])


def trailer(data: bytes, flags: int) -> bytes:
    """Require canonical signature size and exact EOF. Does not check either signature."""
    size = SIG_LEN if flags & SIGNED else 0
    require(len(data) == 2 + size and data[:2] == size.to_bytes(2, "big"))
    return data[2:]


def parse(raw: bytes) -> tuple[Frame, bytes, bytes]:
    """Reject malformed small packets. Does not trust or decrypt them."""
    require(isinstance(raw, bytes) and len(raw) <= LIMIT + MAX_OVERHEAD)
    frame = parse_start(raw)
    offset = len(frame.start) + frame.info.ciphertext_len
    signature = trailer(raw[offset:], frame.info.flags)
    return frame, raw[len(frame.start) : offset], signature
