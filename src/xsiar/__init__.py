"""XSIAR file encryption, migration and recovery."""

from importlib.metadata import PackageNotFoundError, version

from . import xcqe
from .box import generate_secret, open_sealed, seal
from .errors import XsiarError
from .keys import fingerprint, generate_key, load_public, lock, public_pem, unlock
from .migration import migrate
from .passkeys import browser_passkey
from .xcqe import decrypt, encrypt, repair, verify

try:
    __version__ = version("xsiar")
except PackageNotFoundError:
    __version__ = "source"

__all__ = [
    "xcqe",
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
