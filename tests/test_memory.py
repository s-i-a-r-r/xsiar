"""Check actual retained buffers and failure paths without using any real credentials."""

from hashlib import sha256
from io import BytesIO
from unicodedata import normalize

import pytest
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from xsiar import core, generate_keypair, generate_signing_key, keystore, passkeys
from xsiar import reference_contributions as contributions
from xsiar import reference_stream as streams
from xsiar.cli import main
from xsiar.errors import XsiarError
from xsiar.memory import Buffers, temporary


@pytest.fixture
def retained(monkeypatch):
    """Keep views alive to check overwrite independently of garbage collection."""
    original = Buffers.new
    views = []

    def retain(pool, size):
        """Observe the allocation before it is populated. Do not copy its contents."""
        buf = original(pool, size)
        views.append(memoryview(buf))
        return buf

    monkeypatch.setattr(Buffers, "new", retain)
    yield views
    assert views and all(not any(v) for v in views)


def test_cleanup_lifetime(retained):
    """Check in-place cleanup through a live alias even on cancellation."""
    with pytest.raises(KeyboardInterrupt), temporary() as work:
        secret = work.new(7)
        secret[:] = b"example"
        assert str(secret) == repr(secret) == "<redacted>"
        assert any(retained[0])
        raise KeyboardInterrupt
    assert not any(secret)
    with pytest.raises(XsiarError):
        work.new(7)


def test_check_detects_noop(monkeypatch, capsys):
    """A disabled wipe must fail the diagnostic without exposing secret contents."""
    assert main(["memory-check"]) == 0
    assert "passed" in capsys.readouterr().out
    monkeypatch.setattr(Buffers, "clear", lambda self: None)
    for command in ("memory-check", "demo"):
        assert main([command]) == 1
        capture = capsys.readouterr()
        assert not capture.out and capture.err.strip() == str(XsiarError())


def test_password_compatibility(retained):
    """Match the original bytes API while clearing the temporary UTF-8 input."""
    phrase = "A long decomposed cafe\u0301 phrase"
    p = keystore.params()
    expected = Argon2id(salt=p[:16], length=32, iterations=3, lanes=4, memory_cost=65536)
    with temporary() as work:
        result = keystore.stretch(phrase, p, work)
        assert result == expected.derive(normalize("NFC", phrase).encode("utf-8"))
    assert not any(result)


@pytest.mark.parametrize("factory", [generate_keypair, generate_signing_key])
def test_keystore_success_and_failure(factory, retained):
    """Observe seed and key buffers after normal use and failed authentication."""
    key = factory()
    phrase = "disposable passphrase"
    blob = keystore.lock(key, phrase)
    assert keystore.unlock(blob, phrase).export_public() == key.export_public()
    assert all(not any(v) for v in retained)
    retained.clear()
    with pytest.raises(XsiarError):
        keystore.unlock(blob, "incorrect")
    assert sorted(map(len, retained)) == [32, len(blob) - 59]


def test_passkey_seed(retained):
    """Observe the derived seed without claiming erasure inside an authenticator."""
    descriptor, key = passkeys.enroll(lambda _, salt: (b"id", sha256(salt).digest(), 5))
    assert descriptor and key.export_public()
    assert [len(v) for v in retained] == [96]


def test_packet_buffers(retained):
    """Observe real keys and per-holder working storage, including a wrong factor."""
    keys = [generate_keypair(), generate_keypair()]
    signer = generate_signing_key()
    trust = [signer.public_key()]
    packet = core.encrypt(
        b"test", [k.public_key() for k in keys], signer=signer, passphrase="disposable phrase"
    )
    assert {32, 64, 96} <= {len(v) for v in retained}
    assert all(not any(v) for v in retained)
    retained.clear()
    with pytest.raises(XsiarError):
        core.decrypt(packet, keys, trusted_signers=trust, passphrase="wrong")
    assert len(retained) >= 8


def test_stream_abort(retained):
    """A short read must not keep the active stream key live in the traceback."""
    recipients = [generate_keypair().public_key() for _ in range(2)]
    with pytest.raises(XsiarError):
        streams.seal_stream(BytesIO(), BytesIO(), 1, recipients, signer=generate_signing_key())
    assert len(retained) >= 8


def test_contribution_abort(retained):
    """Wipe earlier holder inputs even if the last contribution is damaged."""
    keys = [generate_keypair(), generate_keypair()]
    signer = generate_signing_key()
    trust = [signer.public_key()]
    packet = core.encrypt(b"test", [k.public_key() for k in keys], signer=signer)
    dest = generate_keypair()
    blobs = [
        contributions.contribute(packet, k, combiner=dest.public_key(), trusted_signers=trust)
        for k in keys
    ]
    assert all(not any(v) for v in retained)
    retained.clear()
    blobs[-1] = blobs[-1][:-1] + bytes([blobs[-1][-1] ^ 1])
    with pytest.raises(XsiarError):
        contributions.combine_contributions(packet, blobs, dest, trusted_signers=trust)
    assert len(retained) >= 8
