import unittest
from hashlib import sha256
from unittest.mock import Mock

from cryptography.hazmat.primitives import serialization as ser

import xsiar as x

PHRASE = "testing only - forêt de minuit"


def fake(cid, salt):
    return b"fake ID", sha256(b"test only" + salt).digest()


class Keys(unittest.TestCase):
    def setUp(self):
        self.key = x.generate_key()
        self.fp = x.fingerprint(self.key.public_key())

    def test_public(self):
        pem = x.public_pem(self.key.public_key())
        self.assertEqual(self.fp, x.fingerprint(x.load_public(pem)))
        for bad in (pem + pem, b"", pem[:-15], b"x" * 20000):
            with self.assertRaises(x.XsiarError):
                x.load_public(bad)
        with self.assertRaises(x.XsiarError):
            x.public_pem(self.key)

    def test_phrase(self):
        k = x.lock(self.key, passphrase=PHRASE)
        self.assertNotEqual(k, x.lock(self.key, passphrase=PHRASE))
        self.assertEqual(self.fp, x.fingerprint(x.unlock(k, passphrase=PHRASE).public_key()))
        with self.assertRaises(x.XsiarError):
            x.unlock(k, passphrase=PHRASE + "?")
        for phrase in (None, "", " ", "a" * 1025, "1234", "1" * 30, "short words"):
            with self.assertRaises(x.XsiarError):
                x.lock(self.key, passphrase=phrase)

    def test_both_required(self):
        k = x.lock(self.key, passphrase=PHRASE, passkey=fake)
        for opts in (
            {},
            {"passkey": fake},
            {"passphrase": PHRASE},
            {"passkey": fake, "passphrase": "incorrect"},
        ):
            with self.assertRaises(x.XsiarError):
                x.unlock(k, **opts)
        self.assertEqual(
            self.fp, x.fingerprint(x.unlock(k, passphrase=PHRASE, passkey=fake).public_key())
        )

    def test_missing_or_inconsistent_prf(self):
        k = x.lock(self.key, passkey=fake)
        for val in [
            (b"", bytes(32)),
            (b"bad", bytes(32)),
            (b"fake ID", bytes(31)),
            (b"fake ID", bytes(32)),
        ]:
            with self.assertRaises(x.XsiarError):
                x.unlock(k, passkey=Mock(return_value=val))
        with self.assertRaises(x.XsiarError):
            x.unlock(k)
        self.assertEqual(self.fp, x.fingerprint(x.unlock(k, passkey=fake).public_key()))

    def test_modify_every_key_byte(self):
        k = x.lock(self.key, passkey=fake)
        for i in range(len(k)):
            with self.assertRaises(x.XsiarError):
                x.unlock(k[:i] + bytes([k[i] ^ 1]) + k[i + 1 :], passkey=fake)
        for b in (b"", k[:-1], k + b"x", bytes(20000)):
            with self.assertRaises(x.XsiarError):
                x.unlock(b, passkey=fake)

    def test_legacy_encrypted_pem(self):
        old = self.key.private_bytes(
            ser.Encoding.PEM,
            ser.PrivateFormat.PKCS8,
            ser.BestAvailableEncryption(PHRASE.encode()),
        )
        self.assertEqual(self.fp, x.fingerprint(x.unlock(old, passphrase=PHRASE).public_key()))
        with self.assertRaises(x.XsiarError):
            x.unlock(old, passphrase="wrong")
