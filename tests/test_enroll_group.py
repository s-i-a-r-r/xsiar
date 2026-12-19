"""Disposable enrollment and generator tests. No real credentials are used."""

import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

import pytest

from xsiar import XsiarError, generator
from xsiar.cli import _parts, main
from xsiar.files import write


def test_generator(capsys):
    assert len(generator.WORDS) == len(set(generator.WORDS)) == 290
    for n in (8, 16, 64):
        seq = generator.generate(words=n, separator="dot").split(".")
        assert len(seq) == n and set(seq) <= set(generator.WORDS)
    for n in (15, 48, 1024):
        sample = generator.generate(n)
        assert len(sample) == n
        assert all(set(sample) & set(group) for group in generator.GROUPS.values())
    for kwargs in [
        dict(length=14),
        dict(length=1025),
        dict(words=7),
        dict(words=65),
        dict(groups=["digits"]),
    ]:
        with pytest.raises(XsiarError):
            generator.generate(**kwargs)
    assert main(["password"]) == 1 and capsys.readouterr().out == ""
    with patch.object(sys.stdout, "isatty", return_value=True):
        assert main(["password", "--words", "16"]) == 0
        assert len(capsys.readouterr().out.strip().split("-")) == 16
        assert main(["password", "--length", "0"]) == 1


@pytest.fixture
def owner(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(Path("pw"), b"test signer password")
    assert main("sign-keygen owner --passphrase-file pw".split()) == 0


def test_group(owner, monkeypatch, capsys):
    created = []

    def client(a):
        def device(cid, salt):
            if cid is None:
                cid = bytes([1 + len(created)])
                created.append((a.method, a.device_bound_only))
            return cid, sha256(a.method.encode() + cid + salt).digest(), 5

        return device

    monkeypatch.setattr("xsiar.cli._provider", client)
    monkeypatch.setattr("getpass.getpass", lambda *args: "disposable password for testing")
    setup = "enroll-group keys --sign-passphrase-file pw --member browser-bound@30d --member software@90d --member fido2@never"
    assert main(setup.split()) == 0
    assert main(setup.split()) == 1
    assert created == [("browser", True), ("fido2", False)]
    base = [f"keys/holder-{i:02d}" for i in (1, 2, 3)]
    bundles = [_parts(Path(p))[0] for p in base]
    assert [b.kind for b in bundles] == [2, 1, 2]
    assert bundles[0].until < bundles[1].until and bundles[2].until == 0
    write(Path("message"), b"round trip")
    seal = "seal message packet --i-understand-no-recovery --sign-passphrase-file pw" + "".join(
        " --to " + p for p in base
    )
    assert main(seal.split()) == 0
    unseal = "unseal packet opened --trust owner" + "".join(" --key " + p for p in reversed(base))
    capsys.readouterr()
    wrong = unseal + " --key-method browser --key-method software --key-method browser"
    assert main(wrong.split()) == 1
    assert capsys.readouterr().err == str(XsiarError()) + "\n"
    assert not Path("opened").exists()
    assert (
        main((unseal + " --key-method fido2 --key-method software --key-method browser").split())
        == 0
    )
    assert Path("opened").read_bytes() == b"round trip"
    assert main("enroll-group three --sign-passphrase-file pw".split()) == 0
    assert created[2:] == [("browser", False)] * 3
    assert len(list(Path("three").glob("*.xpk"))) == 3


def test_preflight(owner):
    for opts in [
        "--member browser",
        "--member fido2 --member software@bad",
        "--member fido2 --member invalid",
    ]:
        assert main(("enroll-group none --sign-passphrase-file pw " + opts).split()) == 1
        assert not Path("none").exists()
