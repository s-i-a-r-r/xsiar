from unittest.mock import patch

import pytest

import xsiar as x
from xsiar.lifecycle import DURATIONS, expiry, issue, read_bundle, revocations, revoke


def test_policy():
    signer = x.generate_signing_key()
    owner = signer.public_key()
    for spec in DURATIONS[1:]:
        assert expiry(spec, 100) > 100
    assert expiry("2030-01-01T00:00:00Z", 1) == 1893456000
    for spec in ("2020-13-01", "2000-01-01T00:00:00Z"):
        with pytest.raises(x.XsiarError):
            expiry(spec, 1893456000)
    with patch("xsiar.lifecycle.time", return_value=100):
        data = issue(x.generate_keypair().public_key(), signer, "owner", duration="1h")
    b = read_bundle(data, owner)
    for t in [99, 3700]:
        with pytest.raises(x.XsiarError):
            b.active(now=t)
        assert b.active(now=t, allow_expired=True) == b.public
    assert b.active(now=3699) == b.public
    b2 = read_bundle(issue(x.generate_keypair().public_key(), signer, "new", previous=b), owner)
    assert b2.previous == b.fp
    listing = revoke(b, signer, "replaced")
    revoked = revocations(revoke(b2, signer, "retired", listing), owner)
    assert revoked == {b.fp, b2.fp}
    with pytest.raises(x.XsiarError):
        b.active(revoked, allow_expired=True)
    with pytest.raises(x.XsiarError):
        read_bundle(data, x.generate_signing_key().public_key())
    for raw, read in ((data, read_bundle), (listing, revocations)):
        for bad in (raw[:-1], raw + b"!", raw[:36] + bytes([raw[36] ^ 1]) + raw[37:]):
            with pytest.raises(x.XsiarError):
                read(bad, owner)
