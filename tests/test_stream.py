from io import BytesIO

import pytest

import xsiar as x
from xsiar.stream import inspect_stream, open_stream, seal_stream, verify_stream


@pytest.mark.parametrize("n", [0, 1, 65528, 65529, 65535, 65536, 65537, 131072, 300000])
@pytest.mark.parametrize("pad", [True, False])
def test_stream(n, pad):
    sk = [x.generate_keypair() for _ in range(2)]
    s = x.generate_signing_key()
    trust = [s.public_key()]
    raw = b"x" * n
    dst = BytesIO()
    seal_stream(BytesIO(raw), dst, n, [k.public_key() for k in sk], signer=s, pad=pad)
    blob = dst.getvalue()
    assert inspect_stream(BytesIO(blob)) == verify_stream(BytesIO(blob), trust)
    out = BytesIO()
    open_stream(BytesIO(blob), out, sk, trusted_signers=trust)
    assert out.getvalue() == raw
    for bad in (blob[:-1], blob + b"!", blob[:3500] + bytes([blob[3500] ^ 1]) + blob[3501:]):
        out = BytesIO()
        with pytest.raises(x.XsiarError):
            open_stream(BytesIO(bad), out, sk, trusted_signers=trust)
        assert not out.getvalue()


@pytest.mark.parametrize("suite", list(x.Suite))
def test_differential_stream(suite):
    from xsiar import reference_stream, stream

    sk = [x.generate_keypair() for _ in range(3)]
    signer = x.generate_signing_key()
    for n in [0, 65528, 65529, 65536, 131071, 200011]:
        for a, b in [(stream, reference_stream), (reference_stream, stream)]:
            data = bytes(n)
            enc = BytesIO()
            pw = "test text for extra factor" if n == 0 else None
            a.seal_stream(
                BytesIO(data),
                enc,
                n,
                [k.public_key() for k in sk],
                signer=signer,
                suite=suite,
                context=b"ctx",
                passphrase=pw,
            )
            out = BytesIO()
            b.open_stream(
                BytesIO(enc.getvalue()),
                out,
                sk[::-1],
                trusted_signers=[signer.public_key()],
                context=b"ctx",
                passphrase=pw,
            )
            assert out.getvalue() == data
