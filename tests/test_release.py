"""Regression tests for file safety and credential handling."""

import os
import sqlite3
import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from xsiar import (
    XsiarError,
    armour,
    box,
    cli,
    generate_key,
    hybrid,
    keys,
    migrate,
    signatures,
    vault,
)
from xsiar._files import stable_input


class Safety(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        self.file = Path("plain")
        self.file.write_bytes(b"contents")
        self.seed = hybrid.generate_seed()
        self.pub = hybrid.public(self.seed)

    def test_modified_input(self):
        with self.assertRaises(XsiarError), stable_input(self.file):
            self.file.write_bytes(b"changed length")

    @unittest.skipUnless(os.name == "posix", "POSIX change timestamp")
    def test_same_size_edit_with_restored_mtime(self):
        import time

        before = self.file.stat()

        def change():
            # Allow for coarse-grained filesystems without trusting a fixed delay.
            for _ in range(120):
                self.file.write_bytes(b"modified")
                os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
                if self.file.stat().st_ctime_ns != before.st_ctime_ns:
                    return
                time.sleep(0.01)
            self.skipTest("No observable change timestamp")

        with self.assertRaises(XsiarError), stable_input(self.file):
            change()

    def test_armour_rejects_errors_before_credentials(self):
        import io
        from contextlib import redirect_stderr

        armour.protect(self.file, "hybrid", recipient=self.pub)
        armour.protect(self.file, "phrase", passphrase="synthetic fixture only")
        Path("short").write_bytes(Path("phrase").read_bytes()[:-1])
        for args, message in [
            (["armour", "plain", "plain"], "Output exists"),
            (["armour", "missing", "new"], "regular file"),
            (["check", "plain"], "Invalid Armour"),
            (["check", "short"], "Invalid Armour"),
            (["check", "hybrid"], ".xhkey"),
            (["check", "phrase", "--identity", "unused"], "passphrase"),
            (["unarmour", "hybrid", "plain"], "Output exists"),
        ]:
            with (
                self.subTest(args=args),
                patch("xsiar.cli._ask", return_value="synthetic fixture only") as ask,
                redirect_stderr(io.StringIO()) as err,
            ):
                self.assertEqual(cli.main(args), 1)
                ask.assert_not_called()
                self.assertIn(message, err.getvalue())
        self.assertEqual(self.file.read_bytes(), b"contents")
        self.assertFalse(Path("new").exists())

    @unittest.skipUnless(os.name == "posix", "POSIX replace")
    def test_replaced_input(self):
        with self.assertRaises(XsiarError), stable_input(self.file):
            other = Path("other")
            other.write_bytes(b"contents")
            other.replace(self.file)

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks")
    def test_links(self):
        link = Path("alias")
        link.symlink_to(self.file)
        with self.assertRaises(XsiarError):
            cli._read(link, 128)
        armour.protect(self.file, "packet", recipient=self.pub)
        with self.assertRaises(XsiarError):
            armour.check("packet", seed=self.seed, original=link)

    def test_check_detects_changed_source(self):
        armour.protect(self.file, "packet", recipient=self.pub)
        transfer = armour._transfer

        def change(*args, **kwargs):
            result = transfer(*args, **kwargs)
            with open("packet", "ab") as f:
                f.write(b"!")
            return result

        with patch.object(armour, "_transfer", change), self.assertRaises(XsiarError):
            armour.check("packet", seed=self.seed)

    def test_sync_failure(self):
        with patch("os.fsync", side_effect=OSError("disk full")), self.assertRaises(OSError):
            armour.protect(self.file, "packet", recipient=self.pub)
        self.assertEqual(list(Path().iterdir()), [self.file])

    def test_failed_vault_backup(self):
        with self.assertRaises(sqlite3.DatabaseError):
            vault.backup(self.file, "backup")
        self.assertFalse(Path("backup").exists())
        self.assertFalse(list(Path().glob(".xsiar-*")))

    def test_existing_vault_preserved(self):
        vault.init("vault")
        with self.assertRaises(FileExistsError):
            vault.backup("vault", self.file)
        self.assertEqual(self.file.read_bytes(), b"contents")

    def test_invalid_passkey_material(self):
        for response in (None, (), (b"id", bytes(32))):
            with self.assertRaises(XsiarError):
                keys.lock(generate_key(), passkey=Mock(return_value=response))

    def test_signer_relock(self):
        old = "original private signer phrase"
        new = "replacement private signer phrase"
        blob, public = signatures.create(passphrase=old)
        Path("owner.xskey").write_bytes(blob)
        with patch("xsiar.cli._ask", side_effect=[old, new, new]):
            self.assertEqual(
                cli.main(["relock", "owner.xskey", "new.xskey", "--protect", "phrase"]), 0
            )
        locked = Path("new.xskey").read_bytes()
        signatures.verify(self.file, signatures.sign(self.file, locked, passphrase=new), public)
        with self.assertRaises(XsiarError):
            signatures.sign(self.file, locked, passphrase=old)

    def test_same_recipient_not_rotation(self):
        key = generate_key()
        packet = box.seal(b"hello", recipient=key.public_key())
        with self.assertRaises(XsiarError):
            migrate(packet, source="xsb", old_secret=key, identity=key)
        migrate(packet, source="xsb", old_secret=key, identity=generate_key())
