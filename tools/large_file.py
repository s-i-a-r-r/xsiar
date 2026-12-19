"""Exercise the installed package with disposable synthetic data and the built native CLI."""

import hashlib
import secrets
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from xsiar import Suite, encrypt, generate_keypair, generate_signing_key
from xsiar.stream import open_stream, seal_stream


def check(mebibytes: int, native: Path) -> None:
    """Check whole-file equality and verification. Does not benchmark security or maximum size."""
    if not 1 <= mebibytes <= 4096:
        raise ValueError("Test size must be 1 to 4096 MiB")
    with TemporaryDirectory() as folder:
        base = Path(folder)
        source, packet, output, trust, context = [
            base / name for name in ("source", "packet", "copy", "key", "context")
        ]
        keys = [generate_keypair() for _ in range(3)]
        public = [key.public_key() for key in keys]
        signer = generate_signing_key()
        trust.write_bytes(signer.export_public())
        ctx = b"large-file-test"
        context.write_bytes(ctx)

        def verify(ok: bool) -> None:
            """Check correct and incorrect context paths. Does not load secrets."""
            proc = subprocess.run(
                [native, "verify", packet, "--trust", trust, "--context-file", context],
                capture_output=True,
                check=False,
                timeout=180,
            )
            assert proc.returncode == int(not ok), proc.stderr
            if ok:
                assert b"All 3" in proc.stdout

        packet.write_bytes(encrypt(b"hello", public, signer=signer, context=ctx))
        verify(True)
        expected = hashlib.sha256()
        with source.open("wb") as out:
            for i in range(mebibytes + 1):
                buf = secrets.token_bytes(65535 if i == mebibytes else 1 << 20)
                expected.update(buf)
                out.write(buf)
        size = source.stat().st_size
        with source.open("rb") as src, packet.open("wb") as out:
            seal_stream(src, out, size, public, signer=signer, suite=Suite.DEFAULT, context=ctx)
        verify(True)
        context.write_bytes(ctx + b"!")
        verify(False)
        with packet.open("rb") as src, output.open("wb") as out:
            open_stream(src, out, keys[::-1], trusted_signers=[signer.public_key()], context=ctx)
        with output.open("rb") as result:
            assert (
                size == output.stat().st_size
                and hashlib.file_digest(result, "sha256").digest() == expected.digest()
            )
        print(f"{size:,} plaintext bytes, {packet.stat().st_size:,} packet bytes, SHA-256 matched.")


if __name__ == "__main__":
    check(int(sys.argv[1]), Path(sys.argv[2]).resolve())
