import pytest

from xsiar.errors import XsiarError
from xsiar.keys import HybridPrivateKey, HybridPublicKey, generate_keypair
from xsiar.sign import HybridVerifyKey, check, generate_signing_key
from xsiar.suites import Suite


def test_pair():
    k = generate_keypair()
    assert HybridPublicKey.load(k.export_public()).fingerprint() == k.public_key().fingerprint()
    assert k.public_key().fingerprint() != k.public_key().fingerprint(Suite.AES256)
    for raw in (b"", bytes([255]) * 1600, bytes([255]) * 1568 + bytes(32)):
        with pytest.raises(XsiarError):
            HybridPublicKey.load(raw)
    assert (
        HybridPrivateKey._from_seed(bytes(96)).export_public()
        == HybridPrivateKey._from_seed(bytes(96)).export_public()
    )


def test_signer():
    s = generate_signing_key()
    p = HybridVerifyKey.load(s.export_public())
    sig = s.sign(b"m")
    check([p], p.fingerprint(), sig, b"m")
    for i in (0, 3309):
        with pytest.raises(XsiarError):
            check([p], p.fingerprint(), sig[:i] + bytes([sig[i] ^ 1]) + sig[i + 1 :], b"m")
