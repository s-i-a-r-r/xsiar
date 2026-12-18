"""A complete round trip with temporary keys. No files or network required."""

from xsiar import XsiarError, decrypt, encrypt, generate_key

alice, bob, carol = [generate_key() for _ in range(3)]
message = b"Hello from XSIAR!"
parts = encrypt(message, [k.public_key() for k in (alice, bob, carol)])
restored = decrypt([parts[1], parts[2]], [alice, carol])
assert restored == message
print(restored.decode())
try:
    decrypt(parts[:2], [bob, bob])
except XsiarError:
    print("A duplicate key cannot count as two holders.")
else:
    raise AssertionError("A repeated key was accepted")
