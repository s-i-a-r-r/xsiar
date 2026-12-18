"""Portable stress check with disposable bytes and deterministic corruption cases."""

from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory

from xsiar import XsiarError, armour, hybrid


def run():
    with TemporaryDirectory() as d:
        src, packet, out = [Path(d) / i for i in ("data", "packet", "out")]
        seed = hybrid.generate_seed()
        pub = hybrid.public(seed)
        with src.open("wb") as f:
            for _ in range(128):
                f.write(token_bytes(1 << 20))
            f.write(b"final")
        armour.protect(src, packet, recipient=pub)
        armour.check(packet, seed=seed, original=src)
        armour.restore(packet, out, seed=seed)
        print(armour.check(packet, seed=seed, original=out), "bytes restored and checked")
        packet.unlink()
        src.write_bytes(token_bytes(64))
        armour.protect(src, packet, recipient=pub)
        sample = packet.read_bytes()
        for i in range(len(sample)):
            packet.write_bytes(sample[:i] + bytes([sample[i] ^ 1]) + sample[i + 1 :])
            try:
                armour.check(packet, seed=seed)
            except XsiarError:
                continue
            raise RuntimeError("Corruption accepted at byte " + str(i))
        print(len(sample), "single-byte modifications rejected")


if __name__ == "__main__":
    run()
