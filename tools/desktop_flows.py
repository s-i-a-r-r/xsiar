"""Drive the Qt controls with generated files. Mock only prompts and agent transport."""

from contextlib import chdir
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch

from PySide6.QtWidgets import QApplication, QComboBox, QInputDialog

from xsiar import armour, challenge, cli, hybrid, keys
from xsiar.desktop import PAGES, Window


def main():
    app = QApplication([])
    w = Window()
    w.show()
    controls = {
        cmd: (i, j)
        for i, page in enumerate(PAGES.values())
        for j, (cmd, *_) in enumerate(page[2])
    }
    covered = set()
    phrase = "GUI test passphrase with spaces"

    def run(cmd, *values, text="", expect=True):
        i, j = controls[cmd]
        w.group.button(i).click()
        w.action.setCurrentIndex(j)
        w.form()
        app.processEvents()
        if text:
            w.extra.setPlainText(text)
        for (_, field), value in zip(w.controls, values, strict=True):
            if isinstance(field, QComboBox):
                field.setCurrentIndex(field.findData(value))
                assert field.currentData() == value
            else:
                field.setText(value)
        w.start.click()
        limit = monotonic() + 45
        while not w.panel.isEnabled():
            app.processEvents()
            if monotonic() > limit:
                raise TimeoutError(cmd)
            sleep(0.005)
        app.processEvents()
        assert w.last_ok is expect, (cmd, w.result.text())
        if expect:
            covered.add(cmd)
        return w.extra.toPlainText()

    with (
        TemporaryDirectory() as folder,
        chdir(folder),
        patch.object(QInputDialog, "getText", return_value=(phrase, True)) as ask,
    ):
        sample = b"\x00\xffFile bytes\n"
        Path("data").write_bytes(sample)
        run("hybrid-keygen", "owner", "phrase")
        run("armour", "data", "archive", "owner.xhpub", "aes256", "id")
        assert w.compare.isVisible()
        w.compare.click()
        assert ".xhkey" in w.result.text()
        assert not dict(w.controls)["--identity"].text()
        assert dict(w.controls)["--original"].text() == "data"
        run("check", "archive", "owner.xhkey", "data", "id")
        run("unarmour", "archive", "bad", "owner.xhkey", "other", expect=False)
        assert not Path("bad").exists()
        run("unarmour", "archive", "copy", "owner.xhkey", "id")
        assert Path("copy").read_bytes() == sample
        run("sign-keygen", "author", "phrase")
        run("armour", "data", "bad.xsa", "author.xspub", "aes256", "", expect=False)
        assert ".xhpub" in w.result.text() and not Path("bad.xsa").exists()
        run("sign", "archive", "author.xskey", "sig")
        run("verify-signature", "archive", "author.xspub", "sig")
        run("verify-signature", "data", "author.xspub", "sig", expect=False)
        for k in "abc":
            run("keygen", k, "phrase")
        run("fingerprint", "a.pub")
        run("relock", "b.key", "d.key", "phrase")
        run("recovery-keygen", "holders", "phrase", "phrase", "phrase")
        w.compare.click()
        for letter in "ABC":
            assert dict(w.controls)["Public key " + letter].text() == f"holders-{letter}.pub"
        # Exercise the guided protection controls and a mixed-policy set.
        w.show_page("Keys", "recovery-keygen")
        fields = dict(w.controls)
        fields["--protect-a"].setCurrentIndex(fields["--protect-a"].findData("passkey"))
        assert "without a device" in w.result.text()
        w.helper.click()
        assert "Three passkeys" in w.result.text()
        assert all(fields[f"--protect-{h}"].currentData() == "passkey" for h in "abc")
        fields["--protect-c"].setCurrentIndex(0)
        assert "at least one passkey" in w.result.text()

        def device(cid, salt, *, enrollment=None):
            cid = cid or enrollment.encode()
            return cid, sha256(cid + salt).digest()

        with patch.object(cli, "browser_passkey", device):
            run("recovery-keygen", "mixed", "passkey", "both", "phrase")
            assert [keys.policy(Path(f"mixed-{c}.key").read_bytes()) for c in "ABC"] == [
                2,
                3,
                1,
            ]
            run("encrypt", "data", "mixed-part", "mixed-A.pub", "mixed-B.pub", "mixed-C.pub")
            run(
                "verify",
                "mixed-part.1.xsiar",
                "mixed-part.3.xsiar",
                "mixed-A.key",
                "mixed-B.key",
                "data",
            )
            assert "match the original" in w.result.text()
        with patch.object(cli, "browser_passkey", side_effect=cli.XsiarError("Cancelled.")):
            run("recovery-keygen", "aborted", "phrase", "passkey", "both", expect=False)
            assert "unused passkeys" in w.result.text() and not w.compare.isVisible()
            assert not list(Path().glob("aborted*"))
        run("encrypt", "data", "part", "a.pub", "b.pub", "c.pub")
        pair = ["part.1.xsiar", "part.2.xsiar"]
        run("repair", "repaired", *pair)
        assert Path("repaired").read_bytes() == Path("part.3.xsiar").read_bytes()
        run("verify", *pair, "a.key", "d.key", "data")
        assert "match the original" in w.result.text()
        run("verify", *pair, "a.key", "d.key", "sig", expect=False)
        run("decrypt", "recover", *pair, "a.key", "d.key")
        assert Path("recover").read_bytes() == sample
        msg = "é त 中文"
        token = run("text-seal", "chacha20", "ctx", text=msg)
        assert run("text-open", "ctx", text=token) == msg
        run("seal", "data", "message", "a.pub", "aes256", "")
        run("unseal", "message", "plain", "a.key", "")
        assert Path("plain").read_bytes() == sample
        Path("digest").write_text(sha256(sample).hexdigest())
        run(
            "migrate",
            "verified-export",
            "data",
            "converted",
            "digest",
            "",
            "a.key",
            "",
            "",
            "aes256",
        )
        run("unseal", "converted", "imported", "a.key", "")
        assert Path("imported").read_bytes() == sample
        run("vault init", "vault")
        run("vault add", "vault", "message")
        assert "bytes" in run("vault list", "vault")
        run("vault backup", "vault", "backup")
        run("vault get", "backup", "1", "export")
        assert Path("message").read_bytes() == Path("export").read_bytes()
        run("ssh-keygen", "login", "phrase")
        run("ssh-export", "login.xssh", "export.openssh")
        run("import-ssh", "export.openssh", "migrated", "phrase")
        assert Path("login.pub").read_bytes() == Path("migrated.pub").read_bytes()
        run("backup", "login.xssh", "backup.xsa", "", "", "chacha20", "")
        assert armour.check("backup.xsa", passphrase=phrase, original="login.xssh")
        run("ssh-import", "export.openssh", "other", "phrase")
        assert Path("login.pub").read_bytes() == Path("other.pub").read_bytes()
        with patch("xsiar.ssh.add_identity") as agent:
            run("ssh-add", "login.xssh")
            agent.assert_called_once()
        assert run("hash", "data", "sha256") == sha256(sample).hexdigest()
        assert len(run("random").split("-")) == 12
        run("system")
        run("demo")
        run("challenge", "owner.xhkey", "kit")
        seed = hybrid.unlock(Path("owner.xhkey").read_bytes(), passphrase=phrase)
        armour.restore("kit.xsa", "solution", seed=seed, context=challenge.LABEL)
        ask.return_value = (Path("solution").read_bytes().hex(), True)
        run("judge", "kit")
        ask.return_value = ("", False)
        run("seal", "data", "cancelled", "", "chacha20", "", expect=False)
        assert not Path("cancelled").exists()
    w.close()
    assert covered == set(controls)
    print(
        len(covered), "desktop operations completed. Prompts and SSH agent transport simulated."
    )


if __name__ == "__main__":
    main()
