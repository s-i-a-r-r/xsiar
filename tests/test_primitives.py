import pytest

from xsiar.aead import pad_data, padme, unpad
from xsiar.errors import XsiarError
from xsiar.kdf import schedule
from xsiar.kem import decapsulate, encapsulate
from xsiar.keys import HybridPublicKey, generate_keypair
from xsiar.memory import temporary


def test_exchange():
    k = generate_keypair()
    pk = k.public_key()
    with temporary() as work:
        ct, s = encapsulate(pk, b"h", work)
        assert s == decapsulate(k, b"h", ct, work)
        assert s != decapsulate(k, b"X", ct, work)
        assert schedule([s], (pk.fingerprint(),), ct, work) != schedule(
            [s], (pk.fingerprint(),), ct + b"x", work
        )
        with pytest.raises(XsiarError):
            encapsulate(HybridPublicKey.load(pk.export_public()[:-32] + bytes(32)), b"h", work)
        with pytest.raises(XsiarError):
            decapsulate(k, b"h", ct[:-32] + bytes(32), work)


def test_padding():
    assert [padme(n) for n in (1, 2, 16, 17, 257, 1025)] == [1, 2, 16, 18, 272, 1088]
    assert len(pad_data(b"a")) == len(pad_data(b"ab")) == 256
    assert unpad(pad_data(bytes(65535), True), True) == bytes(65535)
    for data in [b"", bytes(255), bytes(255) + b"a", b"X" + bytes(255)]:
        with pytest.raises(XsiarError):
            unpad(data)
