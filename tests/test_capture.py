import unittest
from dataclasses import replace
from importlib.util import find_spec

from xsiar import XsiarError, generate_secret
from xsiar import capture as c
from xsiar import hybrid as h


@unittest.skipUnless(find_spec("zstandard"), "capture extra required")
class Fields(unittest.TestCase):
    def setUp(self):
        self.seed = h.generate_seed()
        self.pub = h.public(self.seed)
        self.auth = generate_secret()
        self.b = c.Binding(1, "epoch", "leaf", -4, 2, "record")
        self.r = c.Reader([self.seed], auth_key=self.auth)
        self.p = c.seal_field(b"sample", self.pub, self.b, "request_body", auth_key=self.auth)

    def test_all_fields(self):
        for name in c.FIELDS:
            for compressed in (False, True):
                for data in (b"", b"a" * 131073):
                    p = c.seal_field(
                        data, self.pub, self.b, name, auth_key=None, compress=compressed
                    )
                    self.assertEqual(
                        c.Reader([self.seed], auth_key=None).open_field(p, self.b, name), data
                    )

    def test_policy(self):
        for seeds, auth in (([], None), ([self.seed] * 2, None), ([self.seed], bytes(32))):
            with self.assertRaises(XsiarError):
                c.Reader(seeds, auth_key=auth)
        for reader in (
            c.Reader([self.seed], auth_key=None),
            c.Reader([self.seed], auth_key=generate_secret()),
            c.Reader([h.generate_seed()], auth_key=self.auth),
            c.Reader([self.seed], auth_key=self.auth, limit=3),
        ):
            with self.assertRaises(XsiarError):
                reader.open_field(self.p, self.b, "request_body")

    def test_rotation(self):
        old = replace(self.p, kem_key_id="")
        for p in (old, self.p):
            r = c.Reader(
                [h.generate_seed(), self.seed], auth_key=self.auth, allow_unstamped=True
            )
            self.assertEqual(r.open_field(p, self.b, "request_body"), b"sample")
        with self.assertRaises(XsiarError):
            self.r.open_field(old, self.b, "request_body")

    def test_substitutions(self):
        for attr, value in (
            ("request_id", "other"),
            ("epoch_id", "new"),
            ("leaf_id", "x"),
            ("user_id", 42),
            ("workspace_id", 9),
            ("schema_version", 3),
            ("leaf_id", ""),
            ("request_id", "x" * 5000),
            ("user_id", 2**63),
        ):
            with self.assertRaises(XsiarError):
                self.r.open_field(self.p, replace(self.b, **{attr: value}), "request_body")
        for p in (
            replace(self.p, ciphertext=self.p.ciphertext[:-1]),
            replace(self.p, sealed_leaf=bytes(1168)),
            replace(self.p, ciphertext=b""),
        ):
            with self.assertRaises(XsiarError):
                self.r.open_field(p, self.b, "request_body")
        for f in ("unknown", "response_body"):
            with self.assertRaises(XsiarError):
                self.r.open_field(self.p, self.b, f)
        with self.assertRaises(XsiarError):
            c.seal_field(b"abc", self.pub, self.b, "request_body", auth_key=self.auth, limit=2)
