"""Materialize public parser fixtures. Never reads user keys."""

import json
from pathlib import Path

from xsiar import generate_keypair, generate_signing_key
from xsiar.lifecycle import issue


def main() -> None:
    """Populate transient corpora for parser testing only."""
    for name in ("packet", "bundle"):
        folder = Path("fuzz/corpus") / name
        folder.mkdir(parents=True, exist_ok=True)
        if name == "packet":
            for v in json.loads(Path("tests/vectors/signed-packets.json").read_text()):
                (folder / str(v["suite"])).write_bytes(bytes.fromhex(v["packet"]))
        else:
            (folder / "public").write_bytes(
                issue(generate_keypair().public_key(), generate_signing_key(), "sample")
            )


if __name__ == "__main__":
    main()
