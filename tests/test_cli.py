import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from xsiar import XsiarError, cli


class CommandLine(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def cmd(self, *args, expected=0):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            rc = cli.main([str(v) for v in args])
        self.assertEqual(rc, expected, err.getvalue())
        return out.getvalue()

    def test_demo(self):
        self.assertIn("9/9", self.cmd("demo"))

    def test_full_workflow(self):
        names = [self.home / n for n in "ABC"]
        secret = "independent test passphrase"
        with patch("xsiar.cli._ask", return_value=secret):
            for key in names:
                self.cmd("keygen", key)
                self.assertEqual(
                    len(self.cmd("fingerprint", key.with_suffix(".pub")).strip()), 64
                )
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE((self.home / "A.key").stat().st_mode), 0o600)
            a = self.home / "relocked.key"
            self.cmd("relock", self.home / "A.key", a, "--protect", "phrase")
            src = self.home / "data.bin"
            src.write_bytes(b"\x00\xff" + os.urandom(1000))
            self.cmd(
                "encrypt", src, self.home / "file", *[n.with_suffix(".pub") for n in names]
            )
            out = self.home / "out.bin"
            args = [
                self.home / "file.3.xsiar",
                self.home / "file.1.xsiar",
                a,
                self.home / "B.key",
            ]
            self.cmd("decrypt", out, *args)
            self.assertEqual(out.read_bytes(), src.read_bytes())
            out.write_bytes(b"keep")
            self.cmd("decrypt", out, *args, expected=1)
            self.assertEqual(out.read_bytes(), b"keep")
            args[0].write_bytes(bytes(512))
            self.cmd("decrypt", self.home / "bad", *args, expected=1)
            self.assertFalse((self.home / "bad").exists())

    def test_mismatched_phrase_and_missing_file(self):
        with patch("xsiar.cli._ask", side_effect=["first", "different"]):
            self.cmd("keygen", self.home / "a", expected=1)
        self.cmd("fingerprint", self.home / "missing", expected=1)
        self.assertEqual(list(self.home.iterdir()), [])
        with patch("getpass.getpass", side_effect=EOFError):
            with self.assertRaises(XsiarError):
                cli._ask("hidden")

    def test_existing_destination(self):
        taken = self.home / "taken"
        taken.write_bytes(b"saved")
        with self.assertRaises(FileExistsError):
            cli._publish([(self.home / "a", b"x"), (taken, b"y")])
        self.assertEqual(taken.read_bytes(), b"saved")
        self.assertEqual(list(self.home.iterdir()), [taken])

    def test_interrupted_second_link_rolls_back(self):
        real = os.link

        def fail(src, dst):
            if dst.name == "b":
                raise OSError("simulated storage failure")
            real(src, dst)

        with patch("os.link", side_effect=fail), self.assertRaises(OSError):
            cli._publish([(self.home / "a", b"x"), (self.home / "b", b"y")])
        self.assertEqual(list(self.home.iterdir()), [])

    def test_both_cli_no_fallback(self):
        with (
            patch("xsiar.cli._ask", return_value="testing a long random phrase"),
            patch("xsiar.cli.browser_passkey", side_effect=XsiarError("cancelled")),
        ):
            self.cmd("keygen", self.home / "both", "--protect", "both", expected=1)
        self.assertFalse(list(self.home.iterdir()))
