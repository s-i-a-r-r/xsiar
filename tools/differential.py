"""Compare independent Rust messages with the Python oracle. No live credentials."""

import json
from pathlib import Path
from secrets import token_bytes
from warnings import catch_warnings, simplefilter

from xsiar import Suite, core, generate_keypair, generate_signing_key
from xsiar import _native as native


def check() -> None:
    """Exercise both directions, including committed fixtures. No security proof."""
    vectors = json.loads(
        (Path(__file__).resolve().parents[1] / "tests/vectors/signed-packets.json").read_text()
    )
    sample = [native.Recipient(bytes([i]) * 96) for i in (1, 2)]
    signer = native.Signer(bytes([3]) * 32 + bytes([4]) * 32)
    for v in vectors:
        raw = bytes.fromhex(v["packet"])
        assert native.open(raw, sample, [signer.public()], b"", (False, False), None) == b"test"
    total = 0
    for n in (2, 3, 5, 8, 32):
        sk = [generate_keypair() for _ in range(n)]
        pk = [k.public_key() for k in sk]
        s = generate_signing_key()
        trust = [s.public_key()]
        raw_keys = [
            native.Recipient(k._m.private_bytes_raw() + k._x.private_bytes_raw()) for k in sk
        ]
        public = [k.public() for k in raw_keys]
        assert public == [k.export_public() for k in sk]
        signer = native.Signer(s._d.private_bytes_raw() + s._e.private_bytes_raw())
        assert signer.public() == s.export_public()
        for suite in Suite:
            for record, pad, phrase, unsigned, size in [
                (False, True, None, False, 0),
                (False, False, None, True, 1),
                (True, True, None, False, 4096),
                (False, False, None, False, 65536),
                (False, True, "passphrase with café", False, 129),
            ]:
                c = token_bytes(10)
                data = token_bytes(size)
                trust_raw = [signer.public()]
                if record:
                    raw = core.encrypt_record(data, pk, context=c, signer=s, suite=suite, pad=pad)
                else:
                    raw = core.encrypt(
                        data,
                        pk,
                        context=c,
                        signer=None if unsigned else s,
                        suite=suite,
                        pad=pad,
                        allow_unsigned=unsigned,
                        passphrase=phrase,
                    )
                assert native.inspect(raw) == native.verify(raw, trust_raw, c, unsigned) == n
                assert (
                    native.open(raw, raw_keys[::-1], trust_raw, c, (record, unsigned), phrase)
                    == data
                )
                msg = native.seal(
                    data,
                    public,
                    None if unsigned else signer,
                    (suite.value, record, pad, unsigned),
                    c,
                    phrase,
                )
                if record:
                    plain = core.decrypt_record(msg, sk, trusted_signers=trust, context=c)
                else:
                    plain = core.decrypt(
                        msg,
                        sk,
                        trusted_signers=trust,
                        context=c,
                        allow_unsigned=unsigned,
                        passphrase=phrase,
                    )
                assert data == plain
                for bad, subset in (
                    (raw, raw_keys[:-1]),
                    (raw[:-1], raw_keys),
                    (raw[:12] + b"\0" + raw[13:], raw_keys),
                    (raw[:-1] + bytes([raw[-1] ^ 1]), raw_keys),
                ):
                    try:
                        native.open(bad, subset, trust_raw, c, (record, unsigned), phrase)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("Expected rejection")
                total += 1
    print(f"{total} bidirectional scenarios and both frozen vectors passed")


if __name__ == "__main__":
    with catch_warnings():
        simplefilter("ignore", RuntimeWarning)
        check()
