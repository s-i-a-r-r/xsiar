"""Exercise holder policies using generated data and an in-memory device double."""

import io
import os
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from hashlib import sha256
from itertools import combinations, product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from xsiar import XsiarError, cli, decrypt, encrypt, keys, load_public


class RecoveryEnrollment(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.labels = []
        self.secrets = {}
        self.ask = self.enterContext(
            patch.object(cli, "_ask", return_value="disposable sample test phrase")
        )
        self.device = self.enterContext(
            patch.object(cli, "browser_passkey", side_effect=self.provider)
        )

    def provider(self, cid, salt, *, enrollment=None):
        if cid is None:
            self.assertRegex(enrollment, r"^[ABC]-[0-9a-f]{8}$")
            self.labels.append(enrollment)
            cid = os.urandom(16)
            self.secrets[cid] = os.urandom(32)
        return cid, sha256(self.secrets[cid] + salt).digest()

    def test_all_policy_combinations(self):
        for idx, modes in enumerate(product(cli.MODES, repeat=3)):
            with self.subTest(modes=modes):
                self.labels.clear()
                self.ask.reset_mock()
                args = ["recovery-keygen", f"set{idx}"]
                for letter, mode in zip("abc", modes, strict=True):
                    args.extend([f"--protect-{letter}", mode])
                self.assertEqual(cli.main(args), 0)
                holders = [
                    letter for letter, m in zip("ABC", modes, strict=True) if m != "phrase"
                ]
                self.assertEqual([s[0] for s in self.labels], holders)
                self.assertLessEqual(len({s[2:] for s in self.labels}), 1)
                self.assertEqual(self.ask.call_count, 2 * sum(m != "passkey" for m in modes))
                public = []
                unlocked = []
                for letter, mode in zip("ABC", modes, strict=True):
                    name = f"set{idx}-{letter}"
                    wrapped = Path(name + ".key").read_bytes()
                    self.assertEqual(keys.policy(wrapped), cli.MODES[mode])
                    public.append(load_public(Path(name + ".pub").read_bytes()))
                    unlocked.append(cli._load(name + ".key"))
                parts = encrypt(b"test record", public)
                for pair in combinations(unlocked, 2):
                    self.assertEqual(decrypt(parts[::2], pair), b"test record")

    def test_all_passkeys_and_individual_override(self):
        self.assertEqual(cli.main(["recovery-keygen", "private", "--protect", "passkey"]), 0)
        self.ask.assert_not_called()
        self.assertEqual(len(self.secrets), 3)
        Path("data").write_bytes(b"sample file")
        self.assertEqual(
            cli.main(["encrypt", "data", "parts", *[f"private-{k}.pub" for k in "ABC"]]), 0
        )
        self.assertEqual(
            cli.main(
                [
                    "verify",
                    "parts.2.xsiar",
                    "parts.3.xsiar",
                    "private-A.key",
                    "private-C.key",
                    "--original",
                    "data",
                ]
            ),
            0,
        )
        self.ask.assert_not_called()
        self.assertEqual(
            cli.main(
                ["recovery-keygen", "other", "--protect", "passkey", "--protect-b", "both"]
            ),
            0,
        )
        self.assertEqual(self.ask.call_count, 2)
        data = Path("other-B.key").read_bytes()
        for factors in [{"passphrase": self.ask.return_value}, {"passkey": self.provider}]:
            with self.assertRaises(XsiarError):
                keys.unlock(data, **factors)
        self.assertNotIn(self.ask.return_value, self.err.getvalue() + self.out.getvalue())
        self.assertNotIn(str(Path.cwd()), self.err.getvalue())

    def test_cancel_on_any_holder(self):
        for pos in range(3):
            with self.subTest(pos=pos):
                self.device.side_effect = [
                    (os.urandom(16), os.urandom(32)) for _ in range(pos)
                ] + [XsiarError("cancelled")]
                self.assertEqual(
                    cli.main(["recovery-keygen", "kit", "--protect", "passkey"]), 1
                )
                self.assertFalse(list(Path().iterdir()))
                self.assertIn("unused passkeys", self.err.getvalue())
                self.ask.assert_not_called()

    def test_duplicate_device_and_bad_outputs(self):
        for bad in [(b"same", os.urandom(32)), (b"other", bytes(32)), (b"", os.urandom(32))]:
            self.device.side_effect = [(b"same", os.urandom(32)), bad]
            self.assertEqual(cli.main(["recovery-keygen", "kit", "--protect", "passkey"]), 1)
            self.assertFalse(list(Path().iterdir()))
        self.assertIn("same passkey", self.err.getvalue())

    def test_collision_and_failed_directory_do_not_prompt(self):
        Path("kit-C.pub").write_bytes(b"preserved")
        for name in ["kit", "missing/kit"]:
            self.assertEqual(cli.main(["recovery-keygen", name, "--protect", "both"]), 1)
        self.assertEqual(Path("kit-C.pub").read_bytes(), b"preserved")
        self.ask.assert_not_called()
        self.device.assert_not_called()

    def test_mismatch_after_enrollment(self):
        self.ask.side_effect = ["one phrase here", "different phrase"]
        self.assertEqual(cli.main(["recovery-keygen", "kit", "--protect-a", "passkey"]), 1)
        self.assertEqual(self.device.call_count, 1)
        self.assertFalse(list(Path().iterdir()))
        self.assertIn("Passphrases differ", self.err.getvalue())

    def test_interruption_and_one_device_warning(self):
        self.device.side_effect = KeyboardInterrupt
        self.assertEqual(cli.main(["recovery-keygen", "kit", "--protect-a", "passkey"]), 130)
        self.assertIn("without a passkey", self.err.getvalue())
        self.assertIn("unused passkeys", self.err.getvalue())
        self.assertFalse(list(Path().iterdir()))

    def test_invalid_label(self):
        from xsiar import browser_passkey

        with self.assertRaises(XsiarError):
            browser_passkey(None, bytes(32), enrollment="/private/path")
        with self.assertRaises(XsiarError):
            browser_passkey(b"exists", bytes(32), enrollment="A-12345678")
        with self.assertRaises(XsiarError):
            keys.recovery_credential(
                keys.lock(keys.generate_key(), passphrase="dummy test sample data")
            )
