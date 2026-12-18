import hashlib
import io
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization as ser

import xsiar as x
from xsiar import cli, ssh


def fake(cid, salt):
    return b"test-credential", hashlib.sha256(b"only for tests" + salt).digest()


class Identity(unittest.TestCase):
    def test_passkey_and_phrase(self):
        key = ssh.generate_identity()
        opts = dict(passkey=fake, passphrase="test only long phrase")
        blob = ssh.protect_identity(key, **opts)
        self.assertNotIn(key.private_bytes_raw(), blob)
        restored = ssh.unlock_identity(blob, **opts)
        self.assertTrue(ssh.public_line(key).startswith(b"ssh-ed25519 "))
        self.assertEqual(ssh.public_line(key), ssh.public_line(restored))
        restored.public_key().verify(key.sign(b"challenge"), b"challenge")
        with self.assertRaises(x.XsiarError):
            ssh.unlock_identity(blob, passkey=fake)
        with self.assertRaises(x.XsiarError):
            ssh.unlock_identity(blob, passphrase=opts["passphrase"])

    def test_cross_type_rejection(self):
        key = ssh.generate_identity()
        blob = ssh.protect_identity(key, passkey=fake)
        with self.assertRaises(x.XsiarError):
            x.unlock(blob, passkey=fake)
        with self.assertRaises(x.XsiarError):
            ssh.unlock_identity(x.lock(x.generate_key(), passkey=fake), passkey=fake)
        with self.assertRaises(x.XsiarError):
            ssh.protect_identity(x.generate_key(), passkey=fake)
        for i in range(len(blob)):
            with self.assertRaises(x.XsiarError):
                ssh.unlock_identity(
                    blob[:i] + bytes([blob[i] ^ 1]) + blob[i + 1 :], passkey=fake
                )

    def test_input_import(self):
        key = ssh.generate_identity()
        data = key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()
        )
        self.assertEqual(ssh.public_line(key), ssh.public_line(ssh.import_identity(data)))
        for invalid in (b"", data[:60], ssh.public_line(key)):
            with self.assertRaises(x.XsiarError):
                ssh.import_identity(invalid)

    def test_agent_guards(self):
        key = ssh.generate_identity()
        for seconds in (0, -1, 3601, True, "300"):
            with self.assertRaises(x.XsiarError):
                ssh.add_identity(key, seconds=seconds)
        with patch.dict(os.environ, {"SSH_AUTH_SOCK": ""}), self.assertRaises(x.XsiarError):
            ssh.add_identity(key)

    @unittest.skipUnless(os.name == "posix", "POSIX OpenSSH only")
    def test_no_shell_or_secret_arguments(self):
        with (
            patch.dict(os.environ, {"SSH_AUTH_SOCK": "test-socket"}),
            patch("shutil.which", return_value="/usr/bin/ssh-add"),
            patch("subprocess.run") as run,
        ):
            key = ssh.generate_identity()
            ssh.add_identity(key, seconds=120)
            self.assertEqual(
                run.call_args.args[0], ["/usr/bin/ssh-add", "-q", "-t", "120", "-"]
            )
            self.assertTrue(run.call_args.kwargs["input"].startswith(b"-----BEGIN OPENSSH"))
            self.assertFalse(run.call_args.kwargs.get("shell", False))
            run.side_effect = subprocess.CalledProcessError(1, "ssh-add")
            with self.assertRaises(x.XsiarError):
                ssh.add_identity(key)

    def test_commands(self):
        with (
            TemporaryDirectory() as d,
            patch("sys.stdout", new=io.StringIO()),
            patch("sys.stderr", new=io.StringIO()),
            patch("xsiar.cli._ask", return_value="a test passphrase here"),
            patch("xsiar.cli.browser_passkey", fake),
        ):
            prefix = str(Path(d) / "demo")
            self.assertEqual(cli.main(["ssh-keygen", prefix, "--protect", "both"]), 0)
            self.assertEqual(cli.main(["ssh-keygen", prefix]), 1)
            self.assertEqual(
                cli.main(["relock", prefix + ".xssh", prefix + ".new", "--protect", "passkey"]),
                0,
            )
            with patch("xsiar.ssh.add_identity") as add:
                self.assertEqual(cli.main(["ssh-add", prefix + ".new", "--seconds", "80"]), 0)
                self.assertEqual(
                    ssh.public_line(add.call_args.args[0]), Path(prefix + ".pub").read_bytes()
                )
                self.assertEqual(cli.main(["ssh-add", prefix + ".new", "--seconds", "0"]), 1)
            original = ssh.generate_identity()
            src = Path(d) / "source"
            src.write_bytes(
                original.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()
                )
            )
            with patch("xsiar.cli._ask", return_value=""):
                self.assertEqual(
                    cli.main(["ssh-import", str(src), prefix + "2", "--protect", "passkey"]), 0
                )
            self.assertEqual(Path(prefix + "2.pub").read_bytes(), ssh.public_line(original))


class Export(unittest.TestCase):
    def test_reject_weak_export(self):
        for weak in ("", "1234", "x" * 80):
            with self.assertRaises(x.XsiarError):
                ssh.export_identity(ssh.generate_identity(), passphrase=weak)

    def test_encrypted_export(self):
        try:
            import bcrypt
        except ImportError:
            self.skipTest("Install xsiar[ssh] for the OpenSSH password test.")
        self.assertTrue(bcrypt)
        phrase = "disposable sample phrase"
        with (
            TemporaryDirectory() as home,
            patch("sys.stdout", new=io.StringIO()),
            patch("sys.stderr", new=io.StringIO()),
            patch("xsiar.cli._ask", return_value=phrase),
            patch("xsiar.cli.browser_passkey", fake),
        ):
            prefix = str(Path(home) / "test")
            path = Path(home) / "test.openssh"
            self.assertEqual(cli.main(["ssh-keygen", prefix, "--protect", "passkey"]), 0)
            args = ["ssh-export", prefix + ".xssh", str(path)]
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(cli.main(args), 1)
            with self.assertRaises(x.XsiarError):
                ssh.import_identity(path.read_bytes())
            imported = ssh.import_identity(path.read_bytes(), password=phrase.encode())
            self.assertEqual(ssh.public_line(imported), Path(prefix + ".pub").read_bytes())
