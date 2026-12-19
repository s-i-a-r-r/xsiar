"""Disposable product workflows and regression tests for the version 3 interfaces."""

from io import BytesIO
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from xsiar import xcqe as x
from xsiar.cli import main
from xsiar.files import write
from xsiar.lifecycle import issue, revoke
from xsiar.migration import convert


def test_writer():
    signer = x.generate_signing_key()
    keys = [x.generate_keypair() for _ in range(3)]
    recipients = [issue(k.public_key(), signer, str(i)) for i, k in enumerate(keys)]
    writer = x.Writer(signer, recipients, [signer.public_key()])
    reader = x.Reader(keys[::-1], [signer.public_key()])
    binding = x.Binding("hi", "customers", "1", "field", 1)
    raw = writer.seal(b"test", binding)
    assert reader.open(raw, binding) == b"test"
    with pytest.raises(x.XsiarError):
        reader.open(raw, x.Binding("hi", "customers", "1", "field", 2))
    with pytest.raises(x.XsiarError):
        x.Reader(keys[:2], [signer.public_key()]).open(raw, binding)
    with pytest.raises(x.XsiarError):
        x.Writer(signer, recipients, [x.generate_signing_key().public_key()]).seal(b"", binding)
    from xsiar.lifecycle import read_bundle

    blocked = revoke(read_bundle(recipients[0]), signer, "retired")
    with pytest.raises(x.XsiarError):
        x.Writer(signer, recipients, [signer.public_key()], lists=[blocked]).seal(b"", binding)


def test_export(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(Path("pw"), b"example test credential")
    write(Path("source"), bytes(range(256)) * 10)

    def call(args, expected=0):
        assert main(args.split()) == expected, args

    pw = " --passphrase-file pw"
    call("demo")
    call("system")
    call("sign-keygen owner" + pw)
    call("keygen a" + pw)
    call("keygen b" + pw)
    call("sign source sig" + pw)
    call("verify-signature source sig --trust owner")
    call("verify-signature pw sig --trust owner", 1)
    call("hash source")
    seal = " --to a --to b --i-understand-no-recovery" + pw
    keys = " --key b --key a"
    call("migrate-file source failed" + seal + " --key a --key a", 1)
    assert not Path("failed").exists()
    call("migrate-file source result" + seal + keys)
    call("check result --original source --trust owner" + keys + pw)
    call("check result --original pw --trust owner" + keys + pw, 1)
    call("unarmour result copy --trust owner" + keys + pw)
    assert Path("copy").read_bytes() == Path("source").read_bytes()
    call("vault init demo.sqlite")
    call("vault add demo.sqlite --file result --trust owner")
    call("vault list demo.sqlite")
    call("vault backup demo.sqlite --file dup.sqlite")
    call("vault get dup.sqlite --file again --index 1 --trust owner")
    assert Path("again").read_bytes() == Path("result").read_bytes()
    key = AESGCM.generate_key(bit_length=256)
    write(Path("credential"), key)
    nonce = b"x" * 12
    ct = nonce + AESGCM(key).encrypt(nonce, Path("source").read_bytes(), b"test")
    write(Path("aes"), ct)
    call(
        "migrate aes new --from aes-gcm --source-context test --old-identity credential"
        + seal
        + keys
    )
    call("check new --original source --trust owner" + keys + pw)
    with pytest.raises(x.XsiarError):
        convert(BytesIO(ct[:-1]), BytesIO(), "aes-gcm", Path("credential"), None, b"test")
