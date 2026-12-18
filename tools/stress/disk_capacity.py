"""Optional public file API run on an adequately sized private Linux volume.

This separate test writes three full files. Default 64 MiB. Set --full-tib only
on an isolated volume with more than 3 TiB of free storage plus headroom.
"""

import argparse
import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from xsiar import armour, hybrid


def test(full_tib):
    size = (1 << 40) if full_tib else (64 << 20)
    packet = 1218 + size + 16 * (size // (1 << 20))
    reserve = max(2 << 30, size // 10)
    needed = size * 2 + packet + reserve
    if shutil.disk_usage(".").free < needed:
        raise SystemExit(f"Insufficient free space. Need {needed:,} bytes including reserve.")
    start = time.monotonic()

    def record(event, n):
        print(
            json.dumps(
                {
                    "event": event,
                    "bytes": n,
                    "elapsed_s": round(time.monotonic() - start, 3),
                }
            ),
            flush=True,
        )

    secret = hybrid.generate_seed()
    with tempfile.TemporaryDirectory(dir=".") as root:
        src, enc, out = [
            Path(root) / name for name in ("original", "encrypted.xsa", "restored")
        ]
        with src.open("xb") as f:
            for i in range(size >> 20):
                f.write(
                    hashlib.shake_256(b"xsiar-capacity-v1" + i.to_bytes(8, "big")).digest(
                        1 << 20
                    )
                )
                if (i + 1) % 65536 == 0:
                    record("source checkpoint", (i + 1) << 20)
            f.flush()
            os.fsync(f.fileno())
        record("source", src.stat().st_size)
        if (
            armour.protect(src, enc, recipient=hybrid.public(secret), cipher="aes256") != size
            or enc.stat().st_size != packet
        ):
            raise RuntimeError("encryption length mismatch")
        record("ciphertext", packet)
        if armour.check(enc, seed=secret, original=src) != size:
            raise RuntimeError("verification mismatch")
        record("authenticated", size)
        if armour.restore(enc, out, seed=secret) != size or out.stat().st_size != size:
            raise RuntimeError("restore length mismatch")
        with src.open("rb") as before, out.open("rb") as after:
            for i in range(size >> 20):
                block = before.read(1 << 20)
                if len(block) != 1 << 20 or block != after.read(1 << 20):
                    raise RuntimeError(f"block {i} did not match")
            if before.read(1) or after.read(1):
                raise RuntimeError("unexpected extra byte")
    record("PASS", size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--full-tib",
        action="store_true",
        help="write three files totalling just over 3 TiB",
    )
    test(parser.parse_args().full_tib)
