"""Local protection for conventional OpenSSH Ed25519 user identities."""

import os
import shutil
import subprocess

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .errors import XsiarError
from .keys import MAX_KEY, Provider, _open_seed, _protect_seed, _validate_phrase, policy

DOMAIN = b"XS-SSH01"


def generate_identity() -> Ed25519PrivateKey:
    """Generate an SSH signing identity independent of any file-encryption keys."""
    return Ed25519PrivateKey.generate()


def public_line(key: Ed25519PrivateKey) -> bytes:
    """Single line suitable for authorized_keys or an SSH public key file."""
    return key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n"


def import_identity(data: bytes, *, password: bytes | None = None) -> Ed25519PrivateKey:
    """Read a user-supplied OpenSSH Ed25519 identity. No key discovery or file changes."""
    if (
        not isinstance(data, bytes)
        or len(data) > MAX_KEY
        or not data.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
    ):
        raise XsiarError("Expected one OpenSSH private key.")
    try:
        key = ser.load_ssh_private_key(data, password)
    except (ValueError, TypeError, UnsupportedAlgorithm, OverflowError) as exc:
        raise XsiarError(
            "Cannot open that OpenSSH key. Check its passphrase and bcrypt support."
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise XsiarError("Only software Ed25519 identities are supported.")
    return key


def protect_identity(
    key: Ed25519PrivateKey, *, passphrase: str | None = None, passkey: Provider | None = None
) -> bytes:
    if not isinstance(key, Ed25519PrivateKey):
        raise XsiarError("Expected a software Ed25519 identity.")
    return _protect_seed(DOMAIN, key.private_bytes_raw(), passphrase, passkey)


def identity_policy(data: bytes) -> int:
    return policy(data, domain=DOMAIN, seed_size=32)


def unlock_identity(
    data: bytes, *, passphrase: str | None = None, passkey: Provider | None = None
) -> Ed25519PrivateKey:
    return _open_seed(
        data, DOMAIN, 32, passphrase, passkey, Ed25519PrivateKey.from_private_bytes
    )


def add_identity(key: Ed25519PrivateKey, *, seconds: int = 300) -> None:
    """Send one unlocked identity to an explicitly running OpenSSH agent over stdin."""
    if (
        not isinstance(key, Ed25519PrivateKey)
        or type(seconds) is not int
        or not 1 <= seconds <= 3600
    ):
        raise XsiarError("Use an Ed25519 key and an agent lifetime of 1–3600 seconds.")
    # Resolve from trusted platform directories instead of a project-controlled PATH.
    executable = shutil.which("ssh-add", path=os.defpath) if os.name == "posix" else None
    if not executable or not os.environ.get("SSH_AUTH_SOCK"):
        raise XsiarError("A local POSIX OpenSSH agent and ssh-add are required.")
    material = key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()
    )
    try:
        subprocess.run(
            [executable, "-q", "-t", str(seconds), "-"],
            input=material,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=15,
            env={"SSH_AUTH_SOCK": os.environ["SSH_AUTH_SOCK"], "SSH_ASKPASS_REQUIRE": "never"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise XsiarError(
            "The SSH agent did not confirm the operation. Check ssh-add -l."
        ) from exc


def export_identity(key: Ed25519PrivateKey, *, passphrase: str) -> bytes:
    """Create an independent, password-encrypted OpenSSH copy for ssh -i."""
    if not isinstance(key, Ed25519PrivateKey):
        raise XsiarError("Expected an Ed25519 identity.")
    _validate_phrase(passphrase, True)
    if len(passphrase.encode()) > 72:
        raise XsiarError("Choose an OpenSSH password of 15 to 72 UTF-8 bytes.")
    protection = (
        ser.PrivateFormat.OpenSSH.encryption_builder().kdf_rounds(64).build(passphrase.encode())
    )
    try:
        return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, protection)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise XsiarError("OpenSSH export requires the xsiar[ssh] extra with bcrypt.") from exc
