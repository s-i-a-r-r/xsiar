"""Protocol conformance. All identities and plaintext are disposable."""

import json
from contextlib import nullcontext
from hashlib import sha256
from itertools import combinations
from pathlib import Path

import pytest

import xsiar as x
from xsiar.aead import LIMIT
from xsiar.format import ENTRY, parse


@pytest.mark.parametrize("n", [2, 3, 5, 8])
@pytest.mark.parametrize("suite", list(x.Suite))
@pytest.mark.parametrize("signed", [True, False])
def test_matrix(n, suite, signed):
    sk = [x.generate_keypair() for _ in range(n)]
    pk = [k.public_key() for k in sk]
    signer = x.generate_signing_key() if signed else None
    trust = [signer.public_key()] if signed else []
    with nullcontext() if signed else pytest.warns(RuntimeWarning):
        for size in (0, 1, 4096, 2**20, LIMIT):
            msg = bytes(size)
            packet = x.encrypt(
                msg, pk, signer=signer, suite=suite, allow_unsigned=not signed, pad=size < LIMIT
            )
            assert (
                x.decrypt(packet, sk[::-1], trusted_signers=trust, allow_unsigned=not signed) == msg
            )
            if size == 1:
                for count in range(n):
                    for subset in combinations(sk, count):
                        with pytest.raises(x.XsiarError):
                            x.decrypt(
                                packet, subset, trusted_signers=trust, allow_unsigned=not signed
                            )
    if signed:
        with pytest.raises(x.XsiarError):
            x.encrypt(bytes(LIMIT), pk, signer=signer)


def test_bits():
    p = bytes.fromhex(
        json.loads((Path(__file__).parent / "vectors/signed-packets.json").read_text())[0]["packet"]
    )
    from .test_replay import fixtures

    keys, s = fixtures()
    for pos in range(len(p)):
        for bit in range(8):
            q = p[:pos] + bytes([p[pos] ^ (1 << bit)]) + p[pos + 1 :]
            with pytest.raises(x.XsiarError):
                x.decrypt(q, keys, trusted_signers=[s.public_key()])
    h, body, sig = parse(p)
    for q in [
        p[:57] + p[57 + ENTRY : 57 + 2 * ENTRY] + p[57 : 57 + ENTRY] + p[57 + 2 * ENTRY :],
        h.start + body + bytes(2),
        p[:11] + bytes([p[11] & ~4]) + p[12:],
        p[:11] + bytes([p[11] | 8]) + p[12:],
        p[:9] + b"\0\2" + p[11:],
    ]:
        with pytest.raises(x.XsiarError):
            x.decrypt(q, keys, trusted_signers=[s.public_key()])


def test_set_bounds():
    sk = [x.generate_keypair() for _ in range(33)]
    p = [k.public_key() for k in sk]
    s = x.generate_signing_key()
    for n in (0, 1, 33):
        with pytest.raises(x.XsiarError):
            x.encrypt(b"", p[:n], signer=s)
    message = x.encrypt(b"hi", p[:32], signer=s)
    assert (
        x.decrypt(
            message,
            sk[:32],
            trusted_signers=[x.generate_signing_key().public_key(), s.public_key()],
        )
        == b"hi"
    )
    assert sha256(message).digest() != bytes(32)
