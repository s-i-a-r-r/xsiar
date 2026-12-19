from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest

from xsiar import XsiarError
from xsiar.cli import NOTICE, main
from xsiar.files import write


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(Path("pw"), b"synthetic test credential\n")
    write(Path("file"), b"private text")

    def call(cmd, ok=True):
        args = cmd.split()
        if args[0] not in (
            "inspect",
            "verify",
            "key-info",
            "passkey-check",
            "export-public",
            "passkey-export-public",
        ):
            args += ["--passphrase-file", "pw"]
        assert main(args) == (0 if ok else 1), cmd

    call("sign-keygen owner")
    call("keygen a --expires 30d")
    call("keygen b")
    return call


def test_files(run, capsys):
    options = "--to a --to b --i-understand-no-recovery"
    run("seal file out --to a --to b", False)
    assert not Path("out").exists()
    capsys.readouterr()
    run("seal file out " + options)
    assert capsys.readouterr().err.count(NOTICE) == 1
    run("verify out --trust owner")
    run("inspect out")
    run("key-info a")
    assert "All 2" in capsys.readouterr().out
    for bad in ("--key a", "--key a --key a", "--key a --key missing"):
        run("unseal out copy --trust owner " + bad, False)
        assert capsys.readouterr().err == str(XsiarError()) + "\n"
        assert not Path("copy").exists()
    run("unseal out copy --trust owner --key b --key a")
    run("unseal out copy --trust owner --key a --key b", False)
    assert Path("copy").read_bytes() == b"private text"
    run("rotate a")
    run("revoke a")
    run("seal file nope " + options + " --revocations revocations.xrv --allow-expired", False)
    run(
        "rekey out new --trust owner --key a --key b --to a-next --to b --i-understand-no-recovery --revocations revocations.xrv"
    )
    run("unseal new bad --trust owner --key b --key a", False)
    run("unseal new good --trust owner --key b --key a-next")
    run("unseal out prior --trust owner --key b --key a")
    assert Path("prior").read_bytes() == Path("good").read_bytes() == b"private text"


def test_stream(run):
    run("seal file enc --to a --to b --stream --passphrase --i-understand-no-recovery")
    run("inspect enc")
    run("verify enc --trust owner")
    run("unseal enc bad --trust owner --key b --key a", False)
    run("unseal enc good --trust owner --key b --key a --passphrase")
    assert Path("good").read_bytes() == b"private text"


def test_passkey(run):
    def provider(cid, salt):
        return b"id", sha256(salt).digest(), 5

    with patch("xsiar.browser.browser_passkey", provider):
        run("passkey-keygen c --device-bound-only")
        run("passkey-check c")
        run("seal file enc --to a --to c --i-understand-no-recovery")
        run("unseal enc good --trust owner --key a --key c")
        for k in ("a", "c"):
            run(
                f"decapsulate-contribution enc {k}.ctr --trust owner --key {k} --to b --owner owner"
            )
        run(
            "combine-contributions enc merged --key b --trust owner --contribution a.ctr --contribution c.ctr"
        )
        assert Path("merged").read_bytes() == Path("good").read_bytes() == b"private text"


def test_alternate_paths(run, capfdbinary):
    from xsiar.cli import _phrase

    with patch("getpass.getpass", return_value="sample credential"):
        assert _phrase(None, True) == "sample credential"
    with patch("xsiar.browser.browser_passkey", side_effect=XsiarError):
        run("passkey-keygen missing", False)
    run("passkey-check a", False)
    capfdbinary.readouterr()
    run("export-public a")
    assert capfdbinary.readouterr().out == Path("a.xpk").read_bytes()
    run("export-public a.xpk")
    assert capfdbinary.readouterr().out == Path("a.xpk").read_bytes()
    with pytest.raises(SystemExit):
        main(["invalid-command"])
    with patch("xsiar.lifecycle.time", return_value=4102444800):
        run("seal file expired --to a --to b --i-understand-no-recovery", False)
        run("seal file forced --to a --to b --allow-expired --i-understand-no-recovery")
    with patch("xsiar.cli.time", return_value=4102444800):
        run("unseal forced ok --trust owner --key a --key b")
    assert b"Expired key" in capfdbinary.readouterr().err
