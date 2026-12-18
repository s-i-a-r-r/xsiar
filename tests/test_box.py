import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import xsiar as x
from xsiar import box, cli


class Boxes(unittest.TestCase):
    def test_suite_matrix(self):
        key = x.generate_secret()
        identity = x.generate_key()
        self.assertEqual(len(key), 32)
        for suite in ("chacha20", "aes256"):
            for opts, opening in [
                (dict(key=key), dict(key=key)),
                (
                    dict(passphrase="my disposable test phrase"),
                    dict(passphrase="my disposable test phrase"),
                ),
                (dict(recipient=identity.public_key()), dict(private_key=identity)),
            ]:
                b = bytes(range(256)) + "மேகம்".encode()
                p = x.seal(b, context=b"tenant-A", cipher=suite, **opts)
                self.assertEqual(x.open_sealed(p, context=b"tenant-A", **opening), b)
                with self.assertRaises(x.XsiarError):
                    x.open_sealed(p, context=b"tenant-B", **opening)

    def test_wire_format_against_library(self):
        key = x.generate_secret()
        for name, algorithm in (("chacha20", ChaCha20Poly1305), ("aes256", AESGCM)):
            packet = x.seal(b"example", key=key, cipher=name, context=b"v1")
            derived = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=packet[10:42],
                info=packet[:10] + b"/data",
            ).derive(key)
            self.assertEqual(
                algorithm(derived).decrypt(packet[42:54], packet[54:], packet[:54] + b"v1"),
                b"example",
            )

    def test_mutations(self):
        k = x.generate_secret()
        for cipher in box.CIPHERS:
            packet = x.seal(b"arbitrary", key=k, cipher=cipher)
            for i in range(len(packet)):
                with self.assertRaises(x.XsiarError):
                    x.open_sealed(packet[:i] + bytes([packet[i] ^ 3]) + packet[i + 1 :], key=k)
            for p in (b"", packet[:-1], packet + b"x"):
                with self.assertRaises(x.XsiarError):
                    x.open_sealed(p, key=k)
            with self.assertRaises(x.XsiarError):
                x.open_sealed(packet, key=x.generate_secret())

    def test_bounds_and_randomness(self):
        k = x.generate_secret()
        self.assertNotEqual(x.seal(b"", key=k), x.seal(b"", key=k))
        for size in (0, box.LIMIT):
            packet = x.seal(bytes(size), key=k)
            self.assertEqual(x.open_sealed(packet, key=k), bytes(size))
        with self.assertRaises(x.XsiarError):
            x.seal(bytes(box.LIMIT + 1), key=k)
        with self.assertRaises(x.XsiarError):
            x.seal(b"", key=k, context=bytes(box.MAX_CONTEXT + 1))

    def test_reject_wrong_key_modes(self):
        k = x.generate_secret()
        for opts in (
            {},
            {"key": k, "passphrase": "ambiguous"},
            {"recipient": k},
            {"key": bytes(31)},
            {"key": k, "cipher": "unknown"},
        ):
            with self.assertRaises(x.XsiarError):
                x.seal(b"", **opts)
        sk = x.generate_key()
        packet = x.seal(b"", recipient=sk.public_key())
        for opts in (dict(private_key=x.generate_key()), dict(private_key=k), dict(key=k)):
            with self.assertRaises(x.XsiarError):
                x.open_sealed(packet, **opts)

    def test_cli_passphrase_and_recipient(self):
        with (
            TemporaryDirectory() as d,
            patch("xsiar.cli._ask", return_value="test only passphrase abc"),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            prefix = str(Path(d) / "owner")
            self.assertEqual(cli.main(["keygen", prefix]), 0)
            original = Path(d) / "test"
            original.write_bytes(b"one\x00file")
            for cipher, extra, opening in (
                ("aes256", [], []),
                ("chacha20", ["--to", prefix + ".pub"], ["--identity", prefix + ".key"]),
            ):
                out = Path(d) / cipher
                restored = out.with_suffix(".restored")
                self.assertEqual(
                    cli.main(["seal", str(original), str(out), "--cipher", cipher, *extra]), 0
                )
                self.assertEqual(
                    cli.main(
                        ["unseal", str(out), str(restored), *opening, "--context", "wrong"]
                    ),
                    1,
                )
                self.assertFalse(restored.exists())
                self.assertEqual(cli.main(["unseal", str(out), str(restored), *opening]), 0)
                self.assertEqual(restored.read_bytes(), original.read_bytes())

    def test_binary_pipe(self):
        with (
            patch("xsiar.cli._ask", return_value="test only phrase phrase"),
            patch("sys.stdin") as source,
            patch("sys.stdout") as dest,
        ):
            dest.isatty.return_value = False
            source.buffer = io.BytesIO(b"\xff\x00ab")
            dest.buffer = io.BytesIO()
            self.assertEqual(cli.main(["seal", "-", "-"]), 0)
            source.buffer = io.BytesIO(dest.buffer.getvalue())
            dest.buffer = io.BytesIO()
            self.assertEqual(cli.main(["unseal", "-", "-"]), 0)
            self.assertEqual(dest.buffer.getvalue(), b"\xff\x00ab")
