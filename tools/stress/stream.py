"""Exercise both unmodified XS-ARM01 transfer loops, using a bounded in-memory transport.
Run in a private directory on a sparse-capable filesystem, with the release wheel installed.
Usage: python -u stream.py [size_in_MiB] > stream.jsonl
"""

import hashlib
import importlib.metadata
import json
import os
import platform
import queue
import resource
import sys
import tempfile
import threading
import time
from pathlib import Path

import cryptography

from xsiar import armour as a
from xsiar import hybrid


def require(cond):
    if not cond:
        raise RuntimeError("check failed")


C = a.CHUNK
count = int(sys.argv[1]) if len(sys.argv) > 1 else 2**20
size = count * C
require(0 < size <= a.MAX_SIZE and C == 1048576 and a.MAX_SIZE == 2**40)
header = a.HEADER.size + hybrid.WRAP_SIZE
total = size + 16 * count + header


def log(**kwargs):
    print(
        json.dumps(
            dict(
                **kwargs,
                elapsed_s=round(time.monotonic() - t, 4),
                peak_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            )
        ),
        flush=True,
    )


class IndexedSource:
    def __init__(self, fd):
        self.fd = fd
        self.i = 0
        self.buf = bytearray(hashlib.shake_256(b"XSIAR test block v1").digest(C))

    def fileno(self):
        return self.fd

    def read(self, n):
        if self.i == count:
            return b""
        require(n == C)
        self.buf[:8] = self.i.to_bytes(8, "big")
        self.i += 1
        return self.buf


class MatchingSink:
    def __init__(self):
        self.buf = bytearray(hashlib.shake_256(b"XSIAR test block v1").digest(C))
        self.i = 0

    def write(self, raw):
        self.buf[:8] = self.i.to_bytes(8, "big")
        require(raw == self.buf)
        self.i += 1
        if self.i % 16384 == 0 or self.i == count:
            log(matched_MiB=self.i)
        return len(raw)


class Wire:
    def __init__(self, fd):
        self.fd = fd
        self.q = queue.Queue(8)
        self.sent = self.got = 0

    def fileno(self):
        return self.fd

    def write(self, data):
        if not self.sent:
            require(len(data) == header)
            self.q.put(data[: a.HEADER.size], timeout=90)
            self.q.put(data[a.HEADER.size :], timeout=90)
        else:
            require(len(data) == C + 16)
            self.q.put(data, timeout=90)
        self.sent += len(data)
        return len(data)

    def read(self, n):
        data = self.q.get(timeout=90)
        if data is None:
            return b""
        require(len(data) == n)
        self.got += len(data)
        return data


t = time.monotonic()
log(
    event="start",
    utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    xsiar=importlib.metadata.version("xsiar"),
    python=platform.python_version(),
    cryptography=cryptography.__version__,
    armour_sha256=hashlib.sha256(Path(a.__file__).read_bytes()).hexdigest(),
    plaintext_bytes=size,
    container_bytes=total,
    cipher="aes256",
    key="X-Wing",
    io="generated indexed blocks, 8-slot queue, sparse descriptors for fstat only",
)
with tempfile.TemporaryFile(dir=".") as inp, tempfile.TemporaryFile(dir=".") as enc:
    inp.truncate(size)
    enc.truncate(total)
    require(os.fstat(inp.fileno()).st_blocks == 0 and os.fstat(enc.fileno()).st_blocks == 0)
    src = IndexedSource(inp.fileno())
    wire = Wire(enc.fileno())
    dst = MatchingSink()
    seed = hybrid.generate_seed()
    result = []

    def encrypt():
        try:
            result.append(
                a._transfer(
                    src, wire, writing=True, recipient=hybrid.public(seed), cipher="aes256"
                )
            )
        finally:
            wire.q.put(None, timeout=90)

    th = threading.Thread(target=encrypt, daemon=True)
    th.start()
    restored = a._transfer(wire, dst, writing=False, seed=seed)
    th.join(timeout=90)
    require(not th.is_alive() and result == [restored] and restored[0] == size)
    require(dst.i == src.i == count and wire.sent == wire.got == total and wire.q.empty())
    log(
        event="PASS",
        matched_chunks=dst.i,
        plaintext_bytes=size,
        sent=wire.sent,
        received=wire.got,
        input_sha256=result[0][1].hex(),
        restored_sha256=restored[1].hex(),
        wall_MiB_s=round(count / (time.monotonic() - t), 2),
    )
