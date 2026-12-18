# One encrypted message

Use `seal` for a single packet and `open_sealed` to verify and decrypt it. These functions operate on bytes. They work with text encoded as UTF-8, images, database fields and serialized records. The existing `encrypt` and `decrypt` functions retain their three-part behavior.

## Choose one key source

| Use case | Encrypt | Decrypt |
| --- | --- | --- |
| Shared random secret | `seal(data, key=k)` | `open_sealed(packet, key=k)` |
| Long phrase | `seal(data, passphrase=p)` | `open_sealed(packet, passphrase=p)` |
| One recipient | `seal(data, recipient=sk.public_key())` | `open_sealed(packet, private_key=sk)` |

Create a fresh, independent 32-byte shared secret with `generate_secret()`. Keep it in your own secret manager and preserve a backup. Never use a private SSH key, a password padded to length, or a public key as this secret. Use `generate_key()` for the ML-KEM key pair. Only the recipient needs the private key. Anyone with the recipient’s public key can create a message, so the envelope does not authenticate a sender.

```python
import json
from xsiar import generate_key, seal, open_sealed

owner = generate_key()
record = json.dumps({"name": "demo", "value": 42}).encode()
packet = seal(record, recipient=owner.public_key(), cipher="aes256", context=b"row:42")
data = open_sealed(packet, private_key=owner, context=b"row:42")
assert json.loads(data)["value"] == 42
```

The optional context is authenticated but excluded from the packet. Recreate it from a trusted source exactly. Context does not prevent replay at the same location. Public CLI context is visible in command history. Keep secrets out of arguments.

## Files and pipes

```bash
xsiar keygen recipient --protect phrase
xsiar seal README.md document.xsb --to recipient.pub
xsiar unseal document.xsb copy.md --identity recipient.key

printf 'a disposable message' | xsiar seal - text.xsb --to recipient.pub
xsiar unseal text.xsb - --identity recipient.key | wc -c
```

The CLI uses a private terminal for passphrases. The dash selects stdin or redirected stdout. Pipeline input is buffered up to 16 MiB. Use the library with your secret manager for unattended work. Shell redirection can truncate a destination even on failure. For no-overwrite protection use the filename arguments.

## Format XS-BOX01

One packet contains eight ASCII magic bytes, one cipher ID (1 ChaCha20-Poly1305, 2 AES-256-GCM), one key-source ID (1 random key, 2 phrase, 3 ML-KEM-1024), 32 random salt bytes and a 12-byte random nonce. In mode 3 append the 1568-byte ML-KEM ciphertext to this header.

The input key material is the 32-byte secret, the 32-byte Argon2id output (same parameters as [protected keys](FORMAT.md)), or the 32-byte encapsulated secret. Derive 32 bytes via HKDF-SHA-256 with the packet salt and info equal to the first ten header bytes followed by ASCII `/data`. The associated data is the entire header followed by the external context, limited to 64 KiB. Append the encrypted message and 16-byte tag. A fresh salt and nonce are generated for each message. Errors raise `XsiarError`. No plaintext is returned if verification fails.

A cipher name alone does not define a file format. This reader does not open OpenSSL enc, ZIP, disk-encryption or other arbitrary AES containers. It does not add recipient authentication, forward secrecy, replay tracking or a transport protocol.

[Cryptography AEAD documentation](https://cryptography.io/en/latest/hazmat/primitives/aead/) · [HKDF](https://www.rfc-editor.org/rfc/rfc5869)
