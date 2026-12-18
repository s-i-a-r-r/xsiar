import hashlib
import io
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from xsiar import XsiarError, cli, generate_key, generate_secret, open_sealed, seal
from xsiar import migration as m


class Migration(unittest.TestCase):
    def setUp(self):
        self.old = generate_secret()
        self.new = generate_secret()
        self.data = b"test data"

    def test_aead(self):
        for name, algo in m.AEAD.items():
            nonce = generate_secret()[:12]
            record = nonce + algo(self.old).encrypt(nonce, self.data, b"context")
            output = m.migrate(
                record,
                source=name,
                old_secret=self.old,
                key=self.new,
                source_context=b"context",
            )
            self.assertEqual(open_sealed(output, key=self.new, context=b"context"), self.data)
            for packet, aad in [
                (record, b""),
                (record[:-1], b"context"),
                (record + b"!", b"context"),
                (b"x", b"context"),
            ]:
                with self.assertRaises(XsiarError):
                    m.migrate(
                        packet,
                        source=name,
                        old_secret=self.old,
                        key=self.new,
                        source_context=aad,
                    )

    def test_oaep(self):
        sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pkt = sk.public_key().encrypt(
            self.data,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
        new = m.migrate(pkt, source="rsa-oaep-sha256", old_secret=sk, key=self.new)
        self.assertEqual(open_sealed(new, key=self.new), self.data)

    def test_fernet(self):
        key = Fernet.generate_key()
        token = Fernet(key).encrypt(self.data)
        out = m.migrate(token, source="fernet", old_secret=key, key=self.new)
        self.assertEqual(open_sealed(out, key=self.new), self.data)
        for invalid in (token + b"!", token[:-1], b"", b"garbage"):
            with self.assertRaises(XsiarError):
                m.migrate(invalid, source="fernet", old_secret=key, key=self.new)

    def test_xsb(self):
        identity = generate_key()
        for opts, secret in [
            ({"key": self.old}, self.old),
            ({"recipient": identity.public_key()}, identity),
            ({"passphrase": "original test phrase"}, "original test phrase"),
        ]:
            packet = seal(self.data, **opts)
            result = m.migrate(packet, source="xsb", old_secret=secret, key=self.new)
            self.assertEqual(open_sealed(result, key=self.new), self.data)

    def test_rejections(self):
        for opts in (
            dict(source="xsb", old_secret=self.new),
            dict(source="unknown"),
            dict(source="verified-export"),
            dict(source="verified-export", expected_sha256=b"x"),
            dict(source="verified-export", expected_sha256=self.old),
            dict(source="xsb", source_context=b"a", context=b""),
        ):
            with self.assertRaises(XsiarError):
                m.migrate(self.data, key=self.new, **opts)
        with (
            patch.object(m.box, "open_sealed", return_value=b"wrong"),
            self.assertRaises(XsiarError),
        ):
            m.migrate(
                self.data,
                source="verified-export",
                key=self.new,
                expected_sha256=hashlib.sha256(self.data).digest(),
            )

    def test_cli(self):
        with (
            TemporaryDirectory() as t,
            chdir(t),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            phrase = "new test phrase for migration"
            Path("original").write_bytes(self.data)
            Path("digest").write_text(hashlib.sha256(self.data).hexdigest())
            args = ["migrate", "original", "out", "--from", "verified-export"]
            with patch.object(cli, "_ask", return_value=phrase):
                self.assertEqual(cli.main(args), 1)
                self.assertFalse(Path("out").exists())
                self.assertEqual(cli.main([*args, "--digest-file", "digest"]), 0)
                self.assertEqual(cli.main(args), 1)
                self.assertEqual(cli.main(["keygen", "owner"]), 0)
                self.assertEqual(cli.main([*args[:2], "test", "--from", "fernet"]), 1)
                self.assertFalse(Path("test").exists())
            with patch.object(cli, "_ask", side_effect=[phrase, phrase]):
                self.assertEqual(
                    cli.main(
                        [
                            "migrate",
                            "out",
                            "rotated",
                            "--from",
                            "xsb",
                            "--new-identity",
                            "owner.key",
                        ]
                    ),
                    0,
                )
            self.assertEqual(Path("original").read_bytes(), self.data)
            self.assertEqual(
                open_sealed(Path("out").read_bytes(), passphrase=phrase), self.data
            )
