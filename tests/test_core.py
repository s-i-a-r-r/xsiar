from itertools import combinations
from unittest.mock import patch

import pytest

import xsiar as x


@pytest.fixture
def config():
    sk = [x.generate_keypair() for _ in range(3)]
    return sk, [k.public_key() for k in sk], x.generate_signing_key()


def test_core(config):
    sk, p, s = config
    trust = [s.public_key()]
    for suite in x.Suite:
        msg = x.encrypt(b"hi", p, signer=s, suite=suite)
        assert x.verify(msg, trust) == x.inspect(msg)
        assert x.decrypt(msg, sk[::-1], trusted_signers=trust) == b"hi"
        assert x.inspect(msg).recipient_count == 3
        for n in range(3):
            for sub in combinations(sk, n):
                with pytest.raises(x.XsiarError):
                    x.decrypt(msg, sub, trusted_signers=trust)
        for bad in (sk[:2] + sk[:1], sk[:2] + [x.generate_keypair()], sk + [sk[0]]):
            with pytest.raises(x.XsiarError):
                x.decrypt(msg, bad, trusted_signers=trust)
        with pytest.raises(x.XsiarError):
            x.encrypt(b"hi", p + p, signer=s)
        with patch("xsiar.kem.decapsulate", side_effect=AssertionError):
            with pytest.raises(x.XsiarError):
                x.core.decrypt(msg, sk, trusted_signers=[])
            with pytest.raises(x.XsiarError):
                x.core.decrypt(msg, sk, trusted_signers=trust, context=b"other")
        with (
            patch("xsiar.core.cipher", side_effect=AssertionError),
            patch("xsiar.core.schedule", return_value=(bytes(32), bytes(32))),
        ):
            with pytest.raises(x.XsiarError):
                x.core.decrypt(msg, sk, trusted_signers=trust)


def test_profiles(config):
    sk, p, s = config
    trust = [s.public_key()]
    ctx = b'["org","table","row","field",1]'
    msg = x.encrypt_record(b"a", p, signer=s, context=ctx)
    assert x.decrypt_record(msg, sk, trusted_signers=trust, context=ctx) == b"a"
    with pytest.raises(x.XsiarError):
        x.decrypt_record(msg, sk, trusted_signers=trust, context=ctx + b"2")
    with pytest.raises(x.XsiarError):
        x.decrypt(msg, sk, trusted_signers=trust, context=ctx)
    with pytest.raises(x.XsiarError):
        x.encrypt_record(b"", p, signer=s, context=b"")
    with pytest.raises(x.XsiarError):
        x.encrypt(b"", p)
    with pytest.warns(RuntimeWarning):
        raw = x.encrypt(b"", p, allow_unsigned=True, pad=False)
    with pytest.raises(x.XsiarError):
        x.decrypt(raw, sk, trusted_signers=trust)
    with pytest.warns(RuntimeWarning):
        assert x.decrypt(raw, sk, trusted_signers=[], allow_unsigned=True) == b""
    with pytest.warns(RuntimeWarning), pytest.raises(x.XsiarError):
        x.decrypt(
            raw[:-3] + bytes([raw[-3] ^ 1]) + raw[-2:], sk, trusted_signers=[], allow_unsigned=True
        )


def test_contributions(config):
    sk, p, s = config
    c = x.generate_keypair()
    trust = [s.public_key()]
    m = x.encrypt(b"data", p, signer=s)
    items = [x.contribute(m, k, combiner=c.public_key(), trusted_signers=trust) for k in sk]
    assert x.combine_contributions(m, items[::-1], c, trusted_signers=trust) == b"data"
    for bad in (
        items[:-1],
        items[:2] + items[:1],
        items[:2] + [items[2][:-1] + bytes([items[2][-1] ^ 1])],
    ):
        with pytest.raises(x.XsiarError):
            x.combine_contributions(m, bad, c, trusted_signers=trust)
