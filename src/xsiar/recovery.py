"""Streaming file recovery with independently authenticated XS-PART1 frames."""

import os
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from secrets import token_bytes
from struct import Struct

from cryptography.exceptions import InvalidTag

from . import xcqe as core
from ._files import stable_input
from .errors import XsiarError

MAGIC = b"XS-FILE1"
FRAME = Struct(">8s32sQQ")
CHUNK = 4 << 20
MAX_PART = core.PART_HEADER + (core.LIMIT + core.OVERHEAD + 1) // 2
BAD = (
    "Choose two different numbered parts from the same split. Check for damage or missing data."
)
WRONG = (
    "Use two different private .key files from this recovery set. Check both parts and keys."
)


def _require(condition):
    if not condition:
        raise XsiarError(BAD)


def _read_part(file):
    header = file.read(core.PART_HEADER)
    _require(len(header) == core.PART_HEADER and header.startswith(core.PART))
    size = int.from_bytes(header[41:49], "big")
    _require(core.OVERHEAD <= size <= core.LIMIT + core.OVERHEAD)
    return header + file.read((size + 1) // 2)


def _pair(files, large):
    parts = [_read_part(file) for file in files]
    try:
        packet = core.combine(parts, framed=large)
    except XsiarError as exc:
        raise XsiarError(BAD) from exc
    return parts, packet


@contextmanager
def _inputs(paths):
    with ExitStack() as stack:
        files = [stack.enter_context(stable_input(path)) for path in paths]
        heads = [file.read(len(MAGIC)) for file in files]
        _require(len(files) == 2 and heads[0] == heads[1])
        if heads[0] == core.PART:
            for file in files:
                file.seek(0)
        else:
            _require(heads[0] == MAGIC)
        yield files, heads[0] == MAGIC


def preflight(paths):
    with _inputs(paths) as (files, large):
        _pair(files, large)


def split_file(source, prefix, recipients):
    from .cli import _staged

    paths = [Path(f"{prefix}.{i}.xsiar") for i in (1, 2, 3)]
    if len({core.fingerprint(k) for k in recipients}) != 3:
        raise XsiarError(
            "A, B and C must be different recovery .pub files. Create a recovery set first."
        )
    with _staged(paths) as outputs, stable_input(source) as stream:
        size = os.fstat(stream.fileno()).st_size
        large = size > core.LIMIT
        if large:
            for file in outputs:
                file.write(MAGIC)
        ident = token_bytes(32)
        block = CHUNK if large else core.LIMIT
        for i in range(max(1, (size + block - 1) // block)):
            n = min(block, size - i * block)
            data = stream.read(n)
            if len(data) != n:
                raise XsiarError("Source changed. Retry with a closed file.")
            if large:
                data = FRAME.pack(MAGIC, ident, size, i) + data
                parts = core.split(core.seal(data, recipients, framed=True))
            else:
                parts = core.encrypt(data, recipients)
            for file, part in zip(outputs, parts, strict=True):
                file.write(part)
        if stream.read(1):
            raise XsiarError("Source grew during splitting. Retry with a closed file.")
    return size


def recover(paths, keys=None, output=None, original=None):
    """Repair without keys, verify without output, or restore to an unused path."""
    from .cli import _staged

    if keys is None and output is None:
        raise XsiarError("Choose a new path for the rebuilt part.")
    if keys is not None and len({core.fingerprint(k.public_key()) for k in keys}) != 2:
        raise XsiarError(WRONG)

    if original is not None and keys is None:
        raise XsiarError(WRONG)
    compare = stable_input(original) if original is not None else nullcontext()
    with (
        _staged([] if output is None else [output]) as out,
        _inputs(paths) as (files, large),
        compare as reference,
    ):
        if keys is None and large:
            out[0].write(MAGIC)
        index, total, expected, numbers = 0, 0, None, None
        while True:
            parts, packet = _pair(files, large)
            current = [p[8] for p in parts]
            if numbers is None:
                numbers = current
            _require(numbers == current)
            missing = 3 - sum(current)
            if keys is None:
                out[0].write(core.split(packet)[missing])
            else:
                try:
                    data = core.unseal(packet, keys, framed=large)
                except (ValueError, InvalidTag, XsiarError) as exc:
                    raise XsiarError(WRONG) from exc
                if large:
                    _require(len(data) >= FRAME.size)
                    magic, ident, size, seq = FRAME.unpack_from(data)
                    if expected is None:
                        expected = ident, size
                    _require(magic == MAGIC and expected == (ident, size) and seq == index)
                    data = data[FRAME.size :]
                    _require(len(data) == min(CHUNK, size - total) and size > core.LIMIT)
                if reference is not None and reference.read(len(data)) != data:
                    raise XsiarError("The recovered bytes differ from the original.")
                if output is not None:
                    out[0].write(data)
                total += len(data)
            index += 1
            ends = [file.tell() == os.fstat(file.fileno()).st_size for file in files]
            _require(ends[0] == ends[1])
            if ends[0]:
                break
            _require(large)
        if keys is not None and large:
            _require(total == expected[1])
        if reference is not None and reference.read(1):
            raise XsiarError("The original is longer than the recovered file.")
        return missing + 1 if keys is None else total
