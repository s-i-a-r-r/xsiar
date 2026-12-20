"""Test-only fixed transcript replay. Production randomness cannot be injected via public API."""

import json
from pathlib import Path
from unittest.mock import patch

import xsiar as x
from xsiar.format import parse
from xsiar.kem import decapsulate
from xsiar.memory import temporary
from xsiar.sign import DPriv, EPriv


def fixtures():
    keys = [x.HybridPrivateKey._from_seed(bytes([i]) * 96) for i in (1, 2)]
    signer = x.HybridSigningKey(
        DPriv.from_seed_bytes(bytes([3]) * 32), EPriv.from_private_bytes(bytes([4]) * 32)
    )
    return keys, signer


def test_replay():
    keys, s = fixtures()
    vectors = json.loads((Path(__file__).parent / "vectors" / "signed-packets.json").read_text())
    for v in vectors:
        packet = bytes.fromhex(v["packet"])
        frame, _, sig = parse(packet)
        by_id = {k.public_key().fingerprint(frame.info.suite): k for k in keys}
        with temporary() as work:
            exchanges = [
                (ct, decapsulate(by_id[fp], frame.prefix, ct, work))
                for fp, ct in zip(frame.info.fingerprints, frame.exchanges, strict=True)
            ]
            with (
                patch("xsiar.core.token_bytes", return_value=frame.info.nonce),
                patch("xsiar.kem.encapsulate", side_effect=exchanges),
                patch.object(x.HybridSigningKey, "sign", return_value=sig),
            ):
                assert (
                    x.core.encrypt(
                        b"test", [k.public_key() for k in keys], signer=s, suite=x.Suite(v["suite"])
                    )
                    == packet
                )
        assert x.decrypt(packet, keys, trusted_signers=[s.public_key()]) == b"test"
