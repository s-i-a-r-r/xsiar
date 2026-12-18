import io
import os
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from xsiar import (
    XsiarError,
    armour,
    cli,
    commands,
    generate_key,
    generator,
    open_sealed,
    recovery,
)
from xsiar import xcqe as core


class Product(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.keys = [generate_key() for _ in range(3)]
        self.pub = [k.public_key() for k in self.keys]
        self.file = Path("合同 • file.bin")
        self.file.write_bytes(b"abc")
        self.parts = [Path(f"sample.{n}.xsiar") for n in (1, 2, 3)]

    def test_real_stream(self):
        self.file.write_bytes(os.urandom(core.LIMIT + 1))
        size = recovery.split_file(self.file, "sample", self.pub)
        self.assertEqual(size, core.LIMIT + 1)
        self.assertEqual(recovery.recover(self.parts[1:], self.keys[:2], "restored"), size)
        self.assertEqual(commands.digest(self.file), commands.digest("restored"))
        recovery.recover(self.parts[::2], output="repair")
        self.assertEqual(commands.digest("repair"), commands.digest(self.parts[1]))

    def test_pairings_and_damage(self):
        with patch.object(core, "LIMIT", 128), patch.object(recovery, "CHUNK", 64):
            self.file.write_bytes(os.urandom(193))
            recovery.split_file(self.file, "sample", self.pub)
            for i, j in core.PAIRS:
                pair = [self.parts[j], self.parts[i]]
                recovery.preflight(pair)
                for a, b in core.PAIRS:
                    self.assertEqual(recovery.recover(pair, [self.keys[a], self.keys[b]]), 193)
            for paths, keys in [
                (self.parts[:2], self.keys[:1] * 2),
                (self.parts[:2], [generate_key(), self.keys[0]]),
                (self.parts[:1] * 2, self.keys[:2]),
            ]:
                with self.assertRaises(XsiarError):
                    recovery.recover(paths, keys, "fail")
            with self.assertRaises(XsiarError):
                recovery.split_file(self.file, "other", self.pub[:1] * 3)
            saved = [p.read_bytes() for p in self.parts]
            size = core.PART_HEADER + (64 + recovery.FRAME.size + core.OVERHEAD + 1) // 2
            for change in [
                lambda x: x[8 : 8 + size],
                lambda x: x[:-1],
                lambda x: x[: 8 + size],
                lambda x: x[:8] + x[8 + size : 8 + 2 * size] + x[8:],
                lambda x: x + b"!",
                lambda x: x[:-1] + bytes([x[-1] ^ 1]),
            ]:
                for p, data in zip(self.parts, saved, strict=True):
                    p.write_bytes(change(data))
                with self.assertRaises(XsiarError):
                    recovery.recover(self.parts[:2], self.keys[:2], "fail")
                self.assertFalse(Path("fail").exists())
                self.assertFalse(list(Path().glob(".xsiar-*")))

    def test_three_components_on_ssh_export(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        data = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.BestAvailableEncryption(b"sample inner phrase"),
        )
        self.file.write_bytes(data)
        with (
            patch.object(core, "offset", wraps=core.offset) as phase,
            patch.object(core, "derive", wraps=core.derive) as derive,
        ):
            recovery.split_file(self.file, "sample", self.pub)
            self.assertEqual(phase.call_count, core.ND * 25)
            labels = [call.args[2] for call in derive.call_args_list]
            self.assertEqual(labels[0], b"phase")
            self.assertEqual(labels[1:4], [b"wrap" + bytes(pair) for pair in core.PAIRS])
            self.assertTrue(labels[4].startswith(b"payload"))
        recovery.recover(self.parts[::2], self.keys[1:], "copy", self.file)
        self.assertEqual(data, Path("copy").read_bytes())
        packet = bytearray(core.combine([p.read_bytes() for p in self.parts[:2]]))
        packet[core.H_LEN + core.W_LEN] ^= 1
        with self.assertRaises(XsiarError):
            core.decrypt(core.split(bytes(packet))[:2], self.keys[:2])

    def test_kit(self):
        phrase = "testing a long recovery phrase"
        with patch("xsiar.cli._ask", return_value=phrase), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["recovery-keygen", "kit"]), 0)
            self.assertEqual(cli.main(["recovery-keygen", "kit"]), 1)
            self.assertEqual(
                cli.main(
                    ["encrypt", str(self.file), "sample", *[f"kit-{c}.pub" for c in "ABC"]]
                ),
                0,
            )
            args = ["verify", *map(str, self.parts[:2]), "kit-B.key", "kit-A.key"]
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(cli.main(args[:-1] + ["kit-B.key"]), 1)
            self.assertEqual(cli.main(args[:-1] + ["kit-A.pub"]), 1)
            self.assertEqual(
                cli.main(
                    ["encrypt", str(self.file), "bad", "kit-A.key", "kit-B.pub", "kit-C.pub"]
                ),
                1,
            )

    def test_wrong_key_not_file_size(self):
        Path("wrong.xspub").write_bytes(os.urandom(2592))
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(
                cli.main(["armour", str(self.file), "copy", "--to", "wrong.xspub"]), 1
            )
            self.assertIn(".xhpub", err.getvalue())
            self.assertNotIn("1216", err.getvalue())
        with self.assertRaises(XsiarError):
            commands._recipient(str(self.file))
        self.assertFalse(Path("copy").exists())
        self.assertGreater(armour.MAX_SIZE, 1 << 40)

    def test_trusted_export(self):
        prefix = ["armour", str(self.file), "protected", "--digest-file", "trusted"]
        with (
            patch("xsiar.cli._ask", return_value="only a sample phrase"),
            redirect_stderr(io.StringIO()),
        ):
            for digest in ["bad input", "00" * 32]:
                Path("trusted").write_text(digest)
                self.assertEqual(cli.main(prefix), 1)
                self.assertFalse(Path("protected").exists())
            Path("trusted").write_text(commands.digest(self.file))
            self.assertEqual(cli.main(prefix), 0)
            self.assertEqual(
                armour.check(
                    "protected", passphrase="only a sample phrase", original=self.file
                ),
                3,
            )
        recovery.split_file(self.file, "sample", self.pub)
        for other in [b"abd", b"abcd"]:
            Path("different").write_bytes(other)
            with self.assertRaises(XsiarError):
                recovery.recover(self.parts[:2], self.keys[:2], original="different")

    def test_universal_file(self):
        from xsiar import hybrid

        seed = hybrid.generate_seed()
        for i, name in enumerate(
            ["id_ecdsa", "trust.p12", "export.jwk", "private.asc", "device.opaque", "token.txt"]
        ):
            data = os.urandom(i * 1575)
            Path(name).write_bytes(data)
            armour.migrate_file(name, name + ".xsa", seed=seed)
            armour.restore(name + ".xsa", name + ".copy", seed=seed)
            self.assertEqual(Path(name + ".copy").read_bytes(), data)
        with patch("xsiar.cli._ask", return_value="independent sample phrase"):
            self.assertEqual(cli.main(["migrate-file", "device.opaque", "enc"]), 0)
            self.assertEqual(cli.main(["hybrid-keygen", "owner"]), 0)
            self.assertEqual(
                cli.main(["migrate-file", "export.jwk", "hybrid", "--identity", "owner.xhkey"]),
                0,
            )
        with (
            patch("xsiar.armour._transfer", side_effect=[(3, b"a"), (3, b"b")]),
            self.assertRaises(XsiarError),
        ):
            armour.migrate_file(self.file, "wrong", seed=seed)
        self.assertFalse(Path("wrong").exists())

    def test_random(self):
        self.assertGreaterEqual(len(set(generator.WORDS)), 256)
        self.assertEqual(len(set(generator.WORDS)), len(generator.WORDS))
        self.assertEqual(len(commands.password(words=12, separator="dot").split(".")), 12)
        for n in [15, 48, 1024]:
            result = commands.password(length=n)
            self.assertEqual(len(result), n)
            for chars in generator.GROUPS.values():
                self.assertTrue(set(chars) & set(result))
        for opts in [
            dict(length=14),
            dict(length=1025),
            dict(words=7),
            dict(groups=["digits"]),
            dict(groups=[]),
        ]:
            with self.assertRaises(XsiarError):
                commands.password(**opts)
        with patch("sys.stdout.isatty", return_value=True):
            self.assertEqual(cli.main(["password", "--words", "10"]), 0)

    def test_rsa_migration(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        enc = key.public_key().encrypt(
            b"old record",
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
        Path("legacy").write_bytes(enc)
        phrase = "new protected record"
        for fmt in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.OpenSSH):
            Path("rsa").write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    fmt,
                    serialization.BestAvailableEncryption(b"old password"),
                )
            )
            with patch("xsiar.cli._ask", side_effect=["old password", phrase, phrase]):
                self.assertEqual(
                    cli.main(
                        [
                            "migrate",
                            "legacy",
                            ("pkcs" if fmt == serialization.PrivateFormat.PKCS8 else "openssh"),
                            "--from",
                            "rsa-oaep-sha256",
                            "--old-identity",
                            "rsa",
                        ]
                    ),
                    0,
                )
            self.assertEqual(
                open_sealed(
                    Path(
                        "pkcs" if fmt == serialization.PrivateFormat.PKCS8 else "openssh"
                    ).read_bytes(),
                    passphrase=phrase,
                ),
                b"old record",
            )
        for name in (None, self.file, "rsa"):
            with patch("xsiar.cli._ask", return_value="wrong"), self.assertRaises(XsiarError):
                commands._rsa_key(name)
