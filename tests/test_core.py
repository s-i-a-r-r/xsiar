import unittest
from itertools import combinations, product
from random import Random
from unittest.mock import patch

import xsiar as x
from xsiar import xcqe as core


class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [x.generate_key() for _ in range(3)]
        cls.pub = [k.public_key() for k in cls.keys]
        cls.msg = bytes(range(256)) + b"!"
        cls.parts = x.encrypt(cls.msg, cls.pub)
        cls.raw = core.combine(cls.parts[:2])

    def test_every_pair_both_orders(self):
        for parts, keys in product(combinations(self.parts, 2), combinations(self.keys, 2)):
            for p, k in product([parts, parts[::-1]], [keys, keys[::-1]]):
                self.assertEqual(x.decrypt(p, k), self.msg)

    def test_fresh_randomness_and_limits(self):
        self.assertNotEqual(self.parts, x.encrypt(self.msg, self.pub))
        for msg in (b"", b"1", b"12", bytes(65536), bytes(core.LIMIT)):
            parts = x.encrypt(msg, self.pub)
            self.assertEqual(len(parts[0]), 49 + (len(msg) + core.OVERHEAD + 1) // 2)
            self.assertEqual(x.decrypt(parts[1:], self.keys[1:]), msg)
        for msg in (bytes(core.LIMIT + 1), "string"):
            with self.assertRaises(x.XsiarError):
                x.encrypt(msg, self.pub)

    def test_wrong_key_sets(self):
        a, b, c = self.keys
        for keys in ([a], [a, a], [a, b, c], [x.generate_key(), b], [a, b.public_key()]):
            with self.assertRaises(x.XsiarError):
                x.decrypt(self.parts[:2], keys)
        for pub in (self.pub[:2], [a.public_key()] * 3, self.keys):
            with self.assertRaises(x.XsiarError):
                x.encrypt(b"abc", pub)

    def test_corrupted_parts(self):
        a, b, c = self.parts
        alt = x.encrypt(b"other", self.pub)
        for pair in (
            [a],
            [a, a],
            [a, b[:-1]],
            [alt[0], b],
            [a, c + b"x"],
            [a, bytes(8) + b[8:]],
            [b"", a],
            [a, None],
            [a, b, c],
            [a, b[:-1] + bytes([b[-1] ^ 1])],
        ):
            with self.assertRaises(x.XsiarError):
                x.decrypt(pair, self.keys[:2])

    def test_mutation_with_recomputed_checksum(self):
        rng = Random(1618)
        positions = [
            0,
            9,
            20,
            52,
            core.H_LEN - 1,
            core.H_LEN,
            core.H_LEN + 48,
            core.H_LEN + 96,
            core.H_LEN + core.W_LEN,
            core.OVERHEAD - 16,
            -1,
        ]
        for pos in positions + rng.sample(range(len(self.raw)), 128):
            bad = bytearray(self.raw)
            bad[pos] ^= 1 << rng.randrange(8)
            with self.assertRaises(x.XsiarError):
                x.decrypt(core.split(bytes(bad))[:2], self.keys[:2])

    def test_pre_authentication_of_phase_table(self):
        bad = bytearray(self.raw)
        bad[core.H_LEN + core.W_LEN] ^= 1
        with patch.object(core, "decode", side_effect=AssertionError("early decode")):
            with self.assertRaises(x.XsiarError):
                x.decrypt(core.split(bytes(bad))[:2], self.keys[:2])

    def test_truncated_or_oversize_headers(self):
        rng = Random(111)
        part = self.parts[0]
        for n in range(50):
            with self.assertRaises(x.XsiarError):
                x.decrypt([part[:n], self.parts[1]], self.keys[:2])
        for n in (0, 1, core.OVERHEAD - 1, core.LIMIT + core.OVERHEAD + 1, 2**64 - 1):
            with self.assertRaises(x.XsiarError):
                x.decrypt(
                    [p[:41] + n.to_bytes(8, "big") + p[49:] for p in self.parts[:2]],
                    self.keys[:2],
                )
        for _ in range(100):
            with self.assertRaises(x.XsiarError):
                x.decrypt([rng.randbytes(rng.randrange(100)), part], self.keys[:2])

    def test_all_phase_symbols(self):
        cases = list(product(range(5), repeat=5))
        for base in range(0, len(cases), core.ND):
            group = cases[base : base + core.ND]
            group.extend([cases[0]] * (core.ND - len(group)))
            keys = [row[:4] for row in group]
            token = bytes(row[4] for row in group)
            self.assertEqual(core.decode(core.encode(token, keys), keys), token)
