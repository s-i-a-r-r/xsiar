"""Local OpenSSH helpers. XSIAR recipient identities cannot log in to external accounts."""

import os
import shutil
import subprocess  # nosec B404

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .errors import fail, require


def create(phrase: str) -> tuple[bytes, bytes]:
    """Export an encrypted OpenSSH identity for use by SSH. No XSIAR signer is reused."""
    require(len(phrase) >= 15 and len(phrase.encode()) <= 72)
    key = Ed25519PrivateKey.generate()
    protection = (
        ser.PrivateFormat.OpenSSH.encryption_builder().kdf_rounds(64).build(phrase.encode())
    )
    return key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, protection
    ), key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH) + b"\n"


def add_local(data: bytes, phrase: str, seconds: int) -> None:
    """Load an encrypted Ed25519 identity into the selected local agent. Trust the host and agent."""
    require(1 <= seconds <= 3600 and os.name == "posix" and bool(os.environ.get("SSH_AUTH_SOCK")))
    executable = shutil.which("ssh-add", path=os.defpath)
    key = ser.load_ssh_private_key(data, phrase.encode())
    if not executable or not isinstance(key, Ed25519PrivateKey):
        fail()
    subprocess.run(  # nosec B603
        [executable, "-q", "-t", str(seconds), "-"],
        input=key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=15,
        env={"SSH_AUTH_SOCK": os.environ["SSH_AUTH_SOCK"], "SSH_ASKPASS_REQUIRE": "never"},
    )
