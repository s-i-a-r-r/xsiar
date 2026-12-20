"""Check the standalone wheel. Optional comparison requires the installed native wheel."""

import json
import sys
from importlib.metadata import requires
from io import BytesIO
from pathlib import Path
from secrets import token_bytes, token_urlsafe

import xsiar_xcqe as xc
from xsiar_xcqe import keystore
from xsiar_xcqe.keys import HybridPrivateKey
from xsiar_xcqe.lifecycle import issue
from xsiar_xcqe.sign import HybridVerifyKey


def check() -> None:
    """Check all-holder enforcement, context and committed packets. No live keys."""
    assert "xsiar" not in sys.modules
    assert requires("xsiar-xcqe") == ["cryptography==51.0.1"]
    sk = [HybridPrivateKey._from_seed(bytes([i]) * 96) for i in (1, 2)]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from xsiar_xcqe.sign import HybridSigningKey

    known = HybridSigningKey(
        MLDSA65PrivateKey.from_seed_bytes(bytes([3]) * 32),
        Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32),
    )
    anchors = [known.public_key()]
    for vector in json.loads(Path("tests/vectors/signed-packets.json").read_text()):
        assert xc.decrypt(bytes.fromhex(vector["packet"]), sk, trusted_signers=anchors) == b"test"
    holders = [xc.generate_keypair() for _ in range(3)]
    owner, sender = xc.generate_signing_key(), xc.generate_signing_key()
    where = xc.Binding("demo", "orders", "42", "note", 1)
    other = xc.Binding("demo", "orders", "43", "note", 1)
    for suite in xc.Suite:
        bundles = [issue(k.public_key(), owner, "test", suite=suite) for k in holders]
        packet = xc.Writer(sender, bundles, [owner.public_key()], suite).seal(b"test", where)
        trust = [sender.public_key()]
        assert xc.Reader(holders[::-1], trust).open(packet, where) == b"test"
        for keys, raw, loc in [
            (holders[:-1], packet, where),
            (holders, packet, other),
            (holders, packet[:-1], where),
            (holders[:1] * 3, packet, where),
        ]:
            try:
                xc.Reader(keys, trust).open(raw, loc)
            except xc.XsiarError:
                continue
            raise AssertionError("Invalid input accepted")
    assert "xsiar" not in sys.modules
    print("Standalone XCQE verified both vectors, signed records and rejection cases.")


def compare() -> None:
    """Check encrypted key and stream interoperability. No assumption of key object identity."""
    import xsiar.xcqe as native
    from xsiar.keystore import unlock
    from xsiar.sign import HybridVerifyKey as NativeVerify

    phrase = token_urlsafe(32)
    keys = [xc.generate_keypair() for _ in range(3)]
    signer = xc.generate_signing_key()
    native_keys = [unlock(keystore.lock(k, phrase), phrase) for k in keys]
    ns = unlock(keystore.lock(signer, phrase), phrase)
    for left, right, source, dest, signing, verify in (
        (xc, native, keys, native_keys, signer, NativeVerify),
        (native, xc, native_keys, keys, ns, HybridVerifyKey),
    ):
        for suite in left.Suite:
            pub = [k.public_key() for k in source]
            trust = [verify.load(signing.export_public())]
            data = token_bytes(131071)
            pkt = left.encrypt_record(data, pub, context=b"record", signer=signing, suite=suite)
            assert right.decrypt_record(pkt, dest, trusted_signers=trust, context=b"record") == data
            packet, target = BytesIO(), BytesIO()
            left.seal_stream(BytesIO(data), packet, len(data), pub, signer=signing, suite=suite)
            packet.seek(0)
            right.open_stream(packet, target, dest[::-1], trusted_signers=trust)
            assert target.getvalue() == data
    print("Both ciphers passed in both directions for records and streams.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run checks without Python optimization")
    check()
    if sys.argv[1:] == ["--native"]:
        compare()
