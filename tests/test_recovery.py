"""Long-lived compatibility fixtures. All test seeds and sample messages are public."""

import base64
import hashlib
import json
import unittest
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey

import xsiar
from xsiar import cli, core


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [
            MLKEM1024PrivateKey.from_seed_bytes(
                hashlib.sha512(f"XSIAR public fixture {i}".encode()).digest()
            )
            for i in range(3)
        ]
        cls.samples = {}
        for name in ("0.1", "0.2.0a1"):
            record = json.loads(
                (Path(__file__).parent / "vectors" / f"{name}.json").read_text()
            )
            cls.samples[name] = tuple(
                base64.b64decode(p, validate=True) for p in record["parts"]
            )
            if "test_envelope" in record:
                cls.envelope = base64.b64decode(record["test_envelope"], validate=True)

    def test_archived_packets(self):
        for name, parts in self.samples.items():
            for p in combinations(parts, 2):
                for keys in combinations(self.keys, 2):
                    with self.subTest(writer=name):
                        self.assertEqual(
                            xsiar.decrypt(p, keys), b"XSIAR archival recovery check"
                        )
                        self.assertEqual(
                            xsiar.verify(p, keys), len(b"XSIAR archival recovery check")
                        )

    def test_archived_key_envelope(self):
        k = xsiar.unlock(self.envelope, passphrase="Public regression data only")
        self.assertEqual(
            xsiar.fingerprint(k.public_key()), xsiar.fingerprint(self.keys[0].public_key())
        )

    def test_repair_legacy_and_new(self):
        for parts in [
            *self.samples.values(),
            xsiar.encrypt(b"1234", [k.public_key() for k in self.keys]),
        ]:
            for lost in range(3):
                kept = [p for i, p in enumerate(parts) if i != lost]
                self.assertEqual(xsiar.repair(kept[::-1]), parts[lost])

    def test_reject_wrong_pair_and_unknown_version(self):
        a, b = self.samples.values()
        unknown = core.split(b"XSIAR99!" + core.combine(a[:2])[8:])
        for bad in ([a[0], b[1]], [a[2], a[2]], a[:1], unknown[:2]):
            with self.assertRaises(xsiar.XsiarError):
                xsiar.repair(bad)

    def test_verify_failure(self):
        with self.assertRaises(xsiar.XsiarError):
            xsiar.verify(self.samples["0.1"][:2], [self.keys[0], xsiar.generate_key()])

    def test_repair_and_verify_cli(self):
        with TemporaryDirectory() as home, patch("builtins.print"):
            root = Path(home)
            original = self.samples["0.2.0a1"]
            paths = [root / str(i) for i in range(3)]
            for i in (0, 2):
                paths[i].write_bytes(original[i])
            args = ["repair", str(paths[1]), str(paths[0]), str(paths[2])]
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(paths[1].read_bytes(), original[1])
            self.assertEqual(cli.main(args), 1)
            with patch("xsiar.cli._load", side_effect=self.keys[:2]):
                self.assertEqual(
                    cli.main(["verify", str(paths[0]), str(paths[1]), "a", "b"]), 0
                )
            self.assertEqual(set(root.iterdir()), set(paths))

    def test_relock_protection_is_explicit(self):
        with patch("sys.stderr"), self.assertRaises(SystemExit):
            cli.main(["relock", "current", "new"])
