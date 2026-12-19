from hashlib import sha256
from unittest.mock import patch

import pytest

import xsiar as x
from xsiar.keystore import lock
from xsiar.passkeys import derive_key, enroll


def test_prf():
    def provider(cid, salt):
        return b"id", sha256(b"sample" + salt).digest(), 5

    with patch("xsiar.passkeys.token_bytes", return_value=bytes(16)):
        data, k = enroll(provider, device_bound_only=True)
        assert data == enroll(provider, device_bound_only=True)[0]
    assert derive_key(data, provider).export_public() == k.export_public()
    assert enroll(provider)[1].export_public() != k.export_public()
    with pytest.raises(x.XsiarError):
        lock(k, "sample test phrase")
    for flags in (1, 4, 13):
        with pytest.raises(x.XsiarError):
            derive_key(data, lambda c, s, f=flags: (b"id", provider(c, s)[1], f))
    for bad in (
        b"",
        data[:25] + bytes([data[25] ^ 1]) + data[26:],
        data[:-1],
        data[:50] + bytes([data[50] ^ 1]) + data[51:],
    ):
        with pytest.raises(x.XsiarError):
            derive_key(bad, provider)
    with pytest.raises(x.XsiarError):
        derive_key(data, lambda c, s: (b"id", bytes(32), 5))


def test_fido_client():
    from unittest.mock import Mock

    from fido2.webauthn import AuthenticatorData

    from xsiar.fido import _invoke

    c = Mock()
    c.info.extensions = ["hmac-secret"]
    c.make_credential.return_value.raw_id = b"key"
    r = c.get_assertion.return_value.get_response.return_value
    r.raw_id = b"key"
    r.response.authenticator_data = AuthenticatorData.create(sha256(b"localhost").digest(), 5, 0)
    r.client_extension_results.prf.results.first = b"p" * 32
    assert _invoke(c, None, bytes(32)) == (b"key", b"p" * 32, 5)
    assert _invoke(c, b"key", bytes(32)) == (b"key", b"p" * 32, 5)
    c.info.extensions = []
    with pytest.raises(x.XsiarError):
        _invoke(c, None, bytes(32))
