"""Installed Rust module and reference checks."""

import pytest

import xsiar as x
from xsiar import _native, core
from xsiar.lifecycle import issue


def test_native():
    keys = [x.generate_keypair() for _ in range(2)]
    p = [k.public_key() for k in keys]
    s = x.generate_signing_key()
    trust = [s.public_key()]
    bundle = issue(p[0], s, "example")
    _native.bundle(bundle)
    with pytest.raises(ValueError):
        _native.bundle(bundle[:-1])
    packet = x.encrypt(memoryview(b"bytes"), p, signer=s)
    assert core.decrypt(packet, keys, trusted_signers=trust) == b"bytes"
    assert x.decrypt(memoryview(packet), keys, trusted_signers=trust) == b"bytes"
    record = core.encrypt_record(b"x", p, signer=s, context=b"a")
    assert core.decrypt_record(record, keys, trusted_signers=trust, context=b"a") == b"x"
    assert x.decrypt_record(record, keys, trusted_signers=trust, context=b"a") == b"x"
    with pytest.warns(RuntimeWarning):
        raw = core.encrypt(b"", p, allow_unsigned=True, pad=False)
    with pytest.warns(RuntimeWarning):
        assert core.decrypt(raw, keys, trusted_signers=[], allow_unsigned=True) == b""
    with pytest.raises(x.XsiarError):
        core.decrypt(raw, keys, trusted_signers=[])
    with pytest.warns(RuntimeWarning), pytest.raises(x.XsiarError):
        core.decrypt(
            raw[:-3] + bytes([raw[-3] ^ 1]) + raw[-2:],
            keys,
            trusted_signers=[],
            allow_unsigned=True,
        )


def test_contribution_compatibility():
    from xsiar import reference_contributions as ref

    keys = [x.generate_keypair() for _ in range(3)]
    c = x.generate_keypair()
    s = x.generate_signing_key()
    trust = [s.public_key()]
    for suite in x.Suite:
        packet = x.encrypt(b"test", [k.public_key() for k in keys], signer=s, suite=suite)
        for writer, reader in [(ref, x), (x, ref)]:
            blobs = [
                writer.contribute(packet, k, combiner=c.public_key(), trusted_signers=trust)
                for k in keys
            ]
            assert (
                reader.combine_contributions(packet, blobs[::-1], c, trusted_signers=trust)
                == b"test"
            )
            with pytest.raises(x.XsiarError):
                reader.combine_contributions(packet, blobs[:-1], c, trusted_signers=trust)


def test_passphrase_factor_interop():
    """Check normalized input and failure handling. Cannot observe memory after release."""
    keys = [x.generate_keypair() for _ in range(2)]
    sign = x.generate_signing_key()
    pk = [k.public_key() for k in keys]
    trust = [sign.public_key()]
    for writer, reader in ((x, core), (core, x)):
        packet = writer.encrypt(
            b"scratch buffer", pk, signer=sign, passphrase="cafe\u0301 example phrase"
        )
        assert (
            reader.decrypt(packet, keys, trusted_signers=trust, passphrase="café example phrase")
            == b"scratch buffer"
        )
        for phrase in (None, "different phrase"):
            with pytest.raises(x.XsiarError):
                reader.decrypt(packet, keys, trusted_signers=trust, passphrase=phrase)
