import hashlib
import io
import os
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from xsiar import XsiarError, challenge, cli
from xsiar import armour as a
from xsiar import hybrid as h

PHRASE = "private example passphrase"


class Armour(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.enterContext(chdir(temp.name))
        self.src, self.out, self.back = map(Path, ["source", "wrapped", "recovered"])
        self.seed = h.generate_seed()
        self.pub = h.public(self.seed)
        self.src.write_bytes(b"an encrypted blob")

    def test_matrix(self):
        for cipher in ("chacha20", "aes256"):
            for n in (0, 1, a.CHUNK - 1, a.CHUNK, a.CHUNK + 1, a.CHUNK * 2):
                self.src.write_bytes(os.urandom(n))
                a.protect(self.src, self.out, recipient=self.pub, cipher=cipher)
                self.assertEqual(a.check(self.out, seed=self.seed, original=self.src), n)
                a.restore(self.out, self.back, seed=self.seed)
                self.assertEqual(self.src.read_bytes(), self.back.read_bytes())
                self.back.unlink()
                self.out.unlink()

    def test_password(self):
        a.protect(self.src, self.out, passphrase=PHRASE)
        a.check(self.out, passphrase=PHRASE)
        for opts in [
            {"passphrase": "wrong"},
            {"seed": self.seed},
            {"passphrase": PHRASE, "context": b"other"},
        ]:
            with self.assertRaises(XsiarError):
                a.restore(self.out, self.back, **opts)
            self.assertFalse(self.back.exists())

    def test_mutation_and_staging(self):
        self.src.write_bytes(os.urandom(2 * a.CHUNK))
        a.protect(self.src, self.out, recipient=self.pub)
        packet = self.out.read_bytes()
        n = a.HEADER.size + h.WRAP_SIZE
        b = n + a.CHUNK + 16
        cases = [
            packet[:i] + bytes([packet[i] ^ 1]) + packet[i + 1 :]
            for i in (0, 8, 9, 12, 30, 55, 1124, n, b, len(packet) - 1)
        ]
        cases += [
            b"",
            packet[:60],
            packet[:-1],
            packet + b"A",
            packet[:n] + packet[b:] + packet[n:b],
            packet[:b] + packet[n:b],
        ]
        for modified in cases:
            self.out.write_bytes(modified)
            with self.assertRaises(XsiarError):
                a.restore(self.out, self.back, seed=self.seed)
            self.assertFalse(self.back.exists())
            self.assertFalse(list(Path().glob(".xsiar-*")))

    def test_invalid_options(self):
        for opts in (
            {},
            {"recipient": b"x"},
            {"passphrase": "abc"},
            {"recipient": self.pub, "passphrase": PHRASE},
            {"recipient": self.pub, "context": bytes(65537)},
        ):
            with self.assertRaises(XsiarError):
                a.protect(self.src, self.out, **opts)
        with self.assertRaises(XsiarError):
            a.protect(self.src, self.src, recipient=self.pub)
        with self.assertRaises(XsiarError):
            a.check("missing")
        with patch.object(a, "MAX_SIZE", 1), self.assertRaises(XsiarError):
            a.protect(self.src, self.out, recipient=self.pub)
        a.protect(self.src, self.out, recipient=self.pub)
        for opts in (
            {"seed": h.generate_seed()},
            {"seed": self.seed, "context": b"wrong"},
            {"seed": self.seed, "original": self.out},
            {"seed": self.seed, "original": self.src},
        ):
            self.src.write_bytes(b"X" * self.src.stat().st_size)
            with self.assertRaises(XsiarError):
                a.check(self.out, **opts)

    def test_hybrid_protection(self):
        def device(cid, salt):
            return b"credential", hashlib.sha256(salt).digest()

        blob = h.protect(self.seed, passphrase=PHRASE, passkey=device)
        self.assertEqual(h.policy(blob), 3)
        self.assertEqual(h.unlock(blob, passphrase=PHRASE, passkey=device), self.seed)
        for opts in ({"passphrase": PHRASE}, {"passkey": device}):
            with self.assertRaises(XsiarError):
                h.unlock(blob, **opts)
        with self.assertRaises(XsiarError):
            h.protect(self.seed, unknown=True)
        with self.assertRaises(XsiarError):
            h.public(bytes(32))

    def command(self, *args, status=0):
        with (
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
            patch.object(cli, "_ask", return_value=PHRASE),
        ):
            self.assertEqual(cli.main(list(args)), status, args)

    def test_cli_and_challenge(self):
        run = self.command
        run("hybrid-keygen", "one")
        run("relock", "one.xhkey", "two.xhkey", "--protect", "phrase")
        run("armour", "source", "wrapped", "--to", "one.xhpub")
        run("check", "wrapped", "--identity", "two.xhkey", "--original", "source")
        run("unarmour", "wrapped", "recovered", "--identity", "two.xhkey")
        run("challenge", "one.xhkey", "kit")
        run("judge", "kit", status=1)
        seed = h.unlock(Path("one.xhkey").read_bytes(), passphrase=PHRASE)
        a.restore("kit.xsa", "sample", seed=seed, context=challenge.LABEL)
        answer = Path("sample").read_bytes().hex()
        with patch.object(cli, "_ask", return_value=answer):
            self.assertEqual(cli.main(["judge", "kit"]), 0)
        for x in [answer[:-1], "00" * 32]:
            with self.assertRaises(XsiarError):
                challenge.verify(Path("kit.xsa").read_bytes(), Path("kit.json").read_bytes(), x)

    def test_vault(self):
        run = self.command
        run("armour", "source", "wrapped")
        run("check", "wrapped")
        run("vault", "init", "db")
        run("vault", "add", "db", "wrapped")
        run("vault", "add", "db", "source", status=1)
        run("vault", "list", "db")
        run("vault", "backup", "db", "other")
        run("vault", "get", "other", "1", "copy")
        run("vault", "get", "other", "2", "missing", status=1)
        run("vault", "list", "missing", status=1)
        self.assertEqual(self.out.read_bytes(), Path("copy").read_bytes())
        run("hash", "wrapped")
        run("system")
        run("password", status=1)

    def test_detached_signatures(self):
        run = self.command
        run("sign-keygen", "author")
        run("sign", "source", "author.xskey", "file.sig")
        run("verify-signature", "source", "author.xspub", "file.sig")
        run("sign", "source", "author.xskey", "file.sig", status=1)
        self.src.write_bytes(b"new statement")
        run("verify-signature", "source", "author.xspub", "file.sig", status=1)
        run("verify-signature", "source", "author.xskey", "file.sig", status=1)
