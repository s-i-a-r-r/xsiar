import importlib.util
import io
import json
import shutil
import sys
import unittest
from base64 import b64encode
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import xsiar
from xsiar import xcqe as x
from xsiar import xcqe_bridge as bridge


class XCQE(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [x.generate_key() for _ in range(3)]
        cls.pubs = [k.public_key() for k in cls.keys]
        cls.context = b'["tenant1","orders",72,"memo",2]'
        cls.data = b"\x00test\xff"
        cls.parts = x.encrypt_record(cls.data, cls.pubs, context=cls.context)

    def test_record_pairs_and_repair(self):
        for p in combinations(self.parts, 2):
            self.assertIn(x.repair_record(p), set(self.parts) - set(p))
            for k in combinations(self.keys, 2):
                self.assertEqual(x.decrypt_record(p, k, context=self.context), self.data)
        self.assertNotEqual(
            self.parts, x.encrypt_record(self.data, self.pubs, context=self.context)
        )

    def test_reject_substitution_downgrade_and_bad_context(self):
        keys, parts = self.keys[:2], self.parts[:2]
        for ctx in [b"", "text", bytes(65537), self.context + b"!", b"other"]:
            with self.assertRaises(x.XsiarError):
                x.decrypt_record(parts, keys, context=ctx)
        with self.assertRaises(x.XsiarError):
            x.encrypt_record("text", self.pubs, context=self.context)
        with self.assertRaises(x.XsiarError):
            x.decrypt(parts, keys)
        with self.assertRaises(x.XsiarError):
            x.decrypt_record(x.encrypt(self.data, self.pubs)[:2], keys, context=self.context)
        raw = x.combine(parts, record=True)
        for bad in [x.MAGIC + raw[8:], raw[:-1] + bytes([raw[-1] ^ 1])]:
            with self.assertRaises(x.XsiarError):
                x.decrypt_record(x.split(bad)[:2], keys, context=self.context)
        with self.assertRaises(x.XsiarError):
            x.decrypt_record(parts, [keys[0], keys[0]], context=self.context)

    def test_standalone(self):
        with TemporaryDirectory() as folder:
            path = shutil.copy(x.__file__, Path(folder) / "xcqe.py")
            spec = importlib.util.spec_from_file_location("xcqe_copy", path)
            standalone = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(standalone)
            plain = standalone.decrypt_record(
                self.parts[1:], self.keys[:2], context=self.context
            )
            self.assertEqual(plain, self.data)
            self.assertEqual(
                xsiar.decrypt(standalone.encrypt(plain, self.pubs)[:2], self.keys[1:]), plain
            )
            self.assertIs(xsiar.encrypt, x.encrypt)

    def test_bridge(self):
        def enc(v):
            return b64encode(v).decode()

        phrase = "disposable testing data"
        req = {
            "op": "encrypt",
            "context": enc(self.context),
            "data": enc(self.data),
            "public": [enc(xsiar.public_pem(k)) for k in self.pubs],
        }
        result = bridge.handle(req)
        creds = [
            {"key": enc(xsiar.lock(k, passphrase=phrase)), "passphrase": phrase}
            for k in self.keys[1:]
        ]
        self.assertEqual(
            bridge.handle(
                {
                    "op": "decrypt",
                    "parts": result["parts"][::2],
                    "context": req["context"],
                    "private": creds,
                }
            )["data"],
            req["data"],
        )
        for bad in [
            None,
            dict(req, context=""),
            dict(req, op="other"),
            dict(req, public=[]),
            dict(req, data=42),
        ]:
            with self.assertRaises(ValueError):
                bridge.handle(bad)
        with (
            patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(req).encode()))),
            patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())),
        ):
            self.assertEqual(bridge.main(), 0)
        with (
            patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"secret"))),
            patch.object(sys, "stderr", io.StringIO()) as errors,
            patch.object(bridge, "MAX_REQUEST", 2),
        ):
            self.assertEqual(bridge.main(), 1)
            self.assertNotIn("secret", errors.getvalue())
