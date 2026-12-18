"""XSIAR file encryption, migration and recovery."""

from importlib.metadata import PackageNotFoundError, version

from .box import generate_secret, open_sealed, seal
from .core import decrypt, encrypt, repair, verify
from .errors import XsiarError
from .keys import fingerprint, generate_key, load_public, lock, public_pem, unlock
from .migration import migrate
from .passkeys import browser_passkey

try:
    __version__ = version("xsiar")
except PackageNotFoundError:
    __version__ = "source"

__all__ = [
    "XsiarError",
    "browser_passkey",
    "decrypt",
    "encrypt",
    "fingerprint",
    "generate_key",
    "load_public",
    "lock",
    "public_pem",
    "unlock",
    "repair",
    "verify",
    "generate_secret",
    "open_sealed",
    "migrate",
    "seal",
]
