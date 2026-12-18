"""Detached ML-DSA-87 over a domain-separated file digest statement."""

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

from . import keys
from ._files import stable_input
from .errors import XsiarError

DOMAIN = b"XS-SIG01"
CONTEXT = b"XSIAR/file-statement/SHA512/v1"


def create(*, passphrase=None, passkey=None):
    signer = MLDSA87PrivateKey.generate()
    locked = _protect(signer, passphrase=passphrase, passkey=passkey)
    return locked, signer.public_key().public_bytes_raw()


def policy(blob):
    return keys.policy(blob, domain=DOMAIN, seed_size=32)


def _statement(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise XsiarError("Select a regular file.")
    with stable_input(path) as stream:
        start = os.fstat(stream.fileno())
        digest = hashlib.file_digest(stream, "sha512").digest()
        end = os.fstat(stream.fileno())
        if (start.st_size, start.st_mtime_ns) != (end.st_size, end.st_mtime_ns):
            raise XsiarError("File changed during hashing.")
    return DOMAIN + start.st_size.to_bytes(8, "big") + digest


def _protect(signer, *, passphrase=None, passkey=None):
    return keys._protect_seed(DOMAIN, signer.private_bytes_raw(), passphrase, passkey)


def _unlock(blob, *, passphrase=None, passkey=None):
    return keys._open_seed(
        blob, DOMAIN, 32, passphrase, passkey, MLDSA87PrivateKey.from_seed_bytes
    )


def sign(path, blob, *, passphrase=None, passkey=None):
    signer = _unlock(blob, passphrase=passphrase, passkey=passkey)
    return signer.sign(_statement(path), CONTEXT)


def verify(path, signature, public):
    try:
        MLDSA87PublicKey.from_public_bytes(public).verify(signature, _statement(path), CONTEXT)
    except (ValueError, InvalidSignature, TypeError) as exc:
        raise XsiarError("Signature rejected. Verify the file and trusted signer.") from exc
    return True
