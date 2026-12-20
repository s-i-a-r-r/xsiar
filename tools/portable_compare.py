"""Compare the portable distribution with the native build using disposable credentials."""

import importlib.util
import sys
from io import BytesIO
from pathlib import Path
from secrets import token_bytes, token_urlsafe

import xsiar as native
import xsiar.keystore
import xsiar.stream
from xsiar import _native

if not __debug__ or not _native:
    raise SystemExit("Require enabled assertions and an installed native extension")
spec = importlib.util.spec_from_file_location(
    "portable_xsiar", Path(sys.argv[1]) / "xsiar/__init__.py"
)
py = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = py
spec.loader.exec_module(py)
importlib.import_module("portable_xsiar.stream")
for source, reader in ((py, native), (native, py)):
    phrase = token_urlsafe(32)
    keys = [source.generate_keypair() for _ in range(3)]
    pub = [key.public_key() for key in keys]
    dest = [reader.keystore.unlock(source.keystore.lock(key, phrase), phrase) for key in keys]
    s = source.generate_signing_key()
    trust = [reader.HybridVerifyKey.load(s.export_public())]
    for suite in source.Suite:
        raw = token_bytes(131071)
        p = source.encrypt(memoryview(raw), pub, signer=s, passphrase=phrase, suite=suite)
        assert (
            reader.decrypt(memoryview(p), dest[::-1], trusted_signers=trust, passphrase=phrase)
            == raw
        )
        rec = source.encrypt_record(raw, pub, context=b"context", signer=s, suite=suite)
        assert reader.decrypt_record(rec, dest, context=b"context", trusted_signers=trust) == raw
        sink = BytesIO()
        source.stream.seal_stream(
            BytesIO(raw), sink, len(raw), pub, signer=s, suite=suite, passphrase=phrase
        )
        out = BytesIO()
        reader.stream.open_stream(
            BytesIO(sink.getvalue()), out, dest, trusted_signers=trust, passphrase=phrase
        )
        assert out.getvalue() == raw
        comb = source.generate_keypair()
        contributions = [
            source.contribute(p, k, combiner=comb.public_key(), trusted_signers=[s.public_key()])
            for k in keys
        ]
        destcomb = reader.keystore.unlock(source.keystore.lock(comb, phrase), phrase)
        assert (
            reader.combine_contributions(
                p, contributions, destcomb, trusted_signers=trust, passphrase=phrase
            )
            == raw
        )
        print(
            source.__name__,
            reader.__name__,
            suite,
            "passphrase, keys, record, stream and contributions matched",
        )
