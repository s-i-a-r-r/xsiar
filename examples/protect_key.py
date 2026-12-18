"""Protect an in-memory key with a passphrase. Use a real terminal."""

import warnings
from getpass import GetPassWarning, getpass

from xsiar import fingerprint, generate_key, lock, unlock

warnings.simplefilter("error", GetPassWarning)
original = generate_key()
protected = lock(original, passphrase=getpass("New long passphrase: "))
recovered = unlock(protected, passphrase=getpass("Repeat to unlock: "))
assert fingerprint(original.public_key()) == fingerprint(recovered.public_key())
print("Recovered the same key. No files written.")
