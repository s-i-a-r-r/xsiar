"""Run in a private, sparse-capable Linux working directory with at least 16.1 GiB available.
Uses only generated content. Default input is 5 GiB + 1 byte. Deletes test files on exit.
"""

import hashlib
import json
import os
import resource
import shutil
import tempfile
import time
from pathlib import Path

from xsiar import armour as a
from xsiar import hybrid
from xsiar.errors import XsiarError


def require(cond):
    if not cond:
        raise RuntimeError("failed assertion")


def log(**fields):
    print(
        json.dumps(
            dict(
                **fields,
                elapsed_s=round(time.monotonic() - t, 4),
                peak_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            )
        ),
        flush=True,
    )


def compare(one, two):
    with one.open("rb") as f, two.open("rb") as g:
        while data := f.read(a.CHUNK):
            require(data == g.read(len(data)))
        require(not g.read(1))


def expect_failure(label, fn, output):
    try:
        fn()
    except XsiarError as exc:
        require(not output.exists() and not list(output.parent.glob(".xsiar-*")))
        log(rejected=label, error=str(exc), published=False, temp_files=0)
    else:
        raise RuntimeError("Unexpected success")


t = time.monotonic()
n = 5 * (1 << 30) + 1
seed = hybrid.generate_seed()
pub = hybrid.public(seed)
log(event="start", plaintext_bytes=n, mode="X-Wing", cipher="default ChaCha20-Poly1305")
if shutil.disk_usage(".").free < 3 * n + (1 << 30) + (1 << 20):
    raise SystemExit("Allow 16.1 GiB free for the disk test.")
with tempfile.TemporaryDirectory(dir=".") as root:
    p = Path(root)
    plain, enc, out = (p / x for x in ["source", "test.xsa", "result"])
    with plain.open("wb") as f:
        f.truncate(a.MAX_SIZE + 1)
    expect_failure("input 1 TiB + 1 byte", lambda: a.protect(plain, enc, recipient=pub), enc)
    with enc.open("wb") as f:
        f.write(a.HEADER.pack(a.MAGIC, 2, 1, a.MAX_SIZE + 1, os.urandom(32)))
        f.truncate(
            a.HEADER.size
            + hybrid.WRAP_SIZE
            + a.MAX_SIZE
            + 1
            + 16 * ((a.MAX_SIZE // a.CHUNK) + 1)
        )
    expect_failure(
        "header declares 1 TiB + 1 byte", lambda: a.restore(enc, out, seed=seed), out
    )
    enc.unlink()
    with plain.open("wb") as f:
        block = bytearray(hashlib.shake_256(b"XSIAR disk test v1").digest(a.CHUNK))
        for i in range(n // a.CHUNK):
            block[:8] = i.to_bytes(8, "big")
            f.write(block)
        f.write(b"!")
        f.flush()
        os.fsync(f.fileno())
    require(plain.stat().st_size == n)
    log(event="source written", bytes=n)
    require(a.protect(plain, enc, recipient=pub) == n)
    require(
        enc.stat().st_size
        == a.HEADER.size + hybrid.WRAP_SIZE + n + 16 * ((n + a.CHUNK - 1) // a.CHUNK)
    )
    log(event="protect", bytes=enc.stat().st_size)
    require(a.check(enc, seed=seed, original=plain) == n)
    log(event="check SHA-256", matched=True)
    require(a.restore(enc, out, seed=seed) == n)
    compare(plain, out)
    log(event="restore", matched_bytes=n)
    out.unlink()
    with enc.open("r+b") as f:
        f.seek(-1, 2)
        byte = f.read(1)[0]
        f.seek(-1, 2)
        f.write(bytes([byte ^ 1]))
    expect_failure("last tag bit flip", lambda: a.restore(enc, out, seed=seed), out)
    with enc.open("r+b") as f:
        f.truncate(enc.stat().st_size - 1)
    expect_failure("one byte short", lambda: a.restore(enc, out, seed=seed), out)
log(event="PASS")
