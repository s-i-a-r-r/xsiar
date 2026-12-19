import pytest

import xsiar as x
from xsiar.keystore import lock, params, unlock

P = "strong test phrase café"


def test_keystore():
    for k in (x.generate_keypair(), x.generate_signing_key()):
        raw = lock(k, P)
        assert unlock(raw, P).export_public() == k.export_public()
        for bad in (raw[:-1], raw[:10] + bytes([raw[10] ^ 1]) + raw[11:]):
            with pytest.raises(x.XsiarError):
                unlock(bad, P)
    with pytest.raises(x.XsiarError):
        params(8, 1, 1)
    with pytest.warns(UserWarning):
        lock(k, "short")


def test_factor():
    sk = [x.generate_keypair() for _ in range(2)]
    s = x.generate_signing_key()
    m = x.encrypt(b"hi", [k.public_key() for k in sk], signer=s, passphrase=P)
    assert (
        x.decrypt(m, sk, trusted_signers=[s.public_key()], passphrase=P[:-1] + "e\u0301") == b"hi"
    )
    for bad in ("wrong", None):
        with pytest.raises(x.XsiarError):
            x.decrypt(m, sk, trusted_signers=[s.public_key()], passphrase=bad)
