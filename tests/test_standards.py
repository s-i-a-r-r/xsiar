"""Interoperability fixtures. These are selected samples and do not confer certification."""

import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def test_standards():
    folder = Path(__file__).parent / "vectors"
    v = {name: t["case"] for name, t in json.loads((folder / "standards.json").read_text()).items()}
    v.update(json.loads((folder / "rfc.json").read_text()))
    b = bytes.fromhex
    t = v["ML-KEM-keyGen-FIPS203"]
    assert mlkem.MLKEM1024PrivateKey.from_seed_bytes(
        b(t["d"] + t["z"])
    ).public_key().public_bytes_raw() == b(t["ek"])
    t = v["ML-DSA-keyGen-FIPS204"]
    assert mldsa.MLDSA65PrivateKey.from_seed_bytes(
        b(t["seed"])
    ).public_key().public_bytes_raw() == b(t["pk"])
    t = v["ML-DSA-sigVer-FIPS204"]
    mldsa.MLDSA65PublicKey.from_public_bytes(b(t["pk"])).verify(
        b(t["signature"]), b(t["message"]), b(t["context"])
    )
    for name in ("7748", "x25519"):
        t = v[name]
        assert x25519.X25519PrivateKey.from_private_bytes(b(t["private"])).exchange(
            x25519.X25519PublicKey.from_public_bytes(b(t.get("peer", t["public"])))
        ) == b(t["shared"])
    t = v["ecdh_secp256r1"]
    assert ec.derive_private_key(int(t["private"], 16), ec.SECP256R1()).exchange(
        ec.ECDH(), serialization.load_der_public_key(b(t["public"]))
    ) == b(t["shared"])
    for name in ("aes_gcm", "chacha20_poly1305", "8439"):
        t = v[name]
        assert (AESGCM if name == "aes_gcm" else ChaCha20Poly1305)(b(t["key"])).encrypt(
            b(t["iv"]), b(t["msg"]), b(t["aad"])
        ) == b(t["ct"] + t["tag"])
    for name in ("5869", "hkdf_sha256"):
        t = v[name]
        assert HKDF(hashes.SHA256(), len(b(t["okm"])), b(t["salt"]), b(t["info"])).derive(
            b(t["ikm"])
        ) == b(t["okm"])
    for name in ("8032", "ed25519"):
        t = v[name]
        ed25519.Ed25519PublicKey.from_public_bytes(b(t["pk"])).verify(
            b(t["sig"]), b(t.get("msg", ""))
        )
    assert Argon2id(
        salt=bytes([2]) * 16,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=32,
        secret=bytes([3]) * 8,
        ad=bytes([4]) * 12,
    ).derive(bytes([1]) * 32) == b(v["9106"]["output"])
