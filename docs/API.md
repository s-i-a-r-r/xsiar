# Library reference

Use the public functions in `xsiar`. Internal modules and constants can change between versions. The core has one direct runtime dependency, `cryptography>=51.0.1`.

## Choose your API

- [Message API](MESSAGES.md) — `generate_secret`, `seal`, `open_sealed` for a single message.
- [OpenSSH API](SSH.md) — `xsiar.ssh` handles OpenSSH signing identities separately.
- The functions below cover ML-KEM keys and two-of-three recovery. A single ML-KEM key also works with the message API.

## Save and reload a private key

```python
from getpass import getpass
import warnings
from getpass import GetPassWarning
from xsiar import generate_key, load_public, lock, public_pem, unlock, fingerprint

warnings.simplefilter("error", GetPassWarning)
sk = generate_key()
public = public_pem(sk.public_key())
protected = lock(sk, passphrase=getpass("New long passphrase: "))
restored = unlock(protected, passphrase=getpass("Repeat passphrase: "))
assert fingerprint(restored.public_key()) == fingerprint(load_public(public))
```

Only persist `protected` in a private file. Never log its password, the unlocked object, a passkey URL, PRF material or the raw private key. Prefer the CLI for writing protected files. For automation, supply a long phrase through a trusted secret manager in your process.

| API | Return value and conditions |
| --- | --- |
| `generate_key()` | Fresh ML-KEM-1024 private key. Call its `.public_key()` method for a recipient. |
| `public_pem(pk)` / `load_public(pem)` | PEM bytes or parsed ML-KEM-1024 public key |
| `fingerprint(pk)` | Lowercase SHA-256 hex of the raw public key |
| `lock(sk, *, passphrase=None, passkey=None)` | Protected key bytes. Supply a string, a trusted provider or both. |
| `unlock(blob, *, passphrase=None, passkey=None)` | Private key. Supply exactly the policy used to lock it. |
| `encrypt(data, recipients)` | A tuple of three byte strings. Requires three distinct public keys and up to 16 MiB of bytes. |
| `decrypt(parts, keys)` | Original bytes after verification. Supply exactly two matching parts and two distinct private keys. |
| `repair(parts)` | Return the missing encrypted part as bytes. Two distinct matching parts are required. Checksum only. |
| `verify(parts, keys)` | Authenticate in memory and return the message length. Zero is valid for an empty message. Failure raises XsiarError. |
| `browser_passkey` | Local WebAuthn provider. Pass the function itself, for example `lock(sk, passkey=browser_passkey)`. |

Catch `xsiar.XsiarError` for a rejected key, inconsistent data or failed verification. Local I/O, custom provider failures and unsupported crypto backends may raise their own errors. Never return detailed errors to an untrusted caller.

## Minimal device integration

```python
from xsiar import browser_passkey, generate_key, lock, unlock

key = generate_key()
blob = lock(key, passkey=browser_passkey)
same_key = unlock(blob, passkey=browser_passkey)
```

This registers a real passkey. Try the [interactive example](../examples/passkey.py) only when ready. For `both`, supply the same additional phrase to each function.

Custom trusted providers accept `(credential_id_or_None, salt_32_bytes)` and return `(credential_id_bytes, secret_32_bytes)`. None requests enrollment. The secret must be unpredictable and reproducible for this credential and salt only after user verification. Never use a success flag, device identifier or a biometric hash as the secret. Test doubles in the test suite are deliberately insecure.

## Troubleshooting

| Symptom | Next check |
| --- | --- |
| Command missing | Run `python -m xsiar --help` with the interpreter used by pip. |
| Unsupported ML-KEM or Argon2id | Use a current official cryptography wheel on a compatible platform. Some custom backends or restricted providers lack required algorithms. |
| No interactive terminal | Use the library with a secret manager. The CLI refuses echoed passphrase input. |
| Device verification unavailable | Check the PRF and local browser requirements. A new passkey cannot reproduce an old credential. |
| Recovery failed | Verify the two distinct key fingerprints and part set, then try another intact pair. Never edit the binary parts. |
| Hard link or permission failure | Use a private local directory on a filesystem with hard-link support, or work with the bytes API. |

## New interfaces in 0.4

See [Armour and signing](ARMOUR.md), [migration](MIGRATION.md) and [capture](CAPTURE.md) for binary layouts and examples. These submodules can be imported explicitly.

| Call | Return value |
| --- | --- |
| `hybrid.generate_seed()`, `hybrid.public(seed)` | 32 private bytes and 1,216 public bytes respectively |
| `hybrid.protect(seed, passphrase=p, passkey=browser_passkey)` | Encrypted hybrid reader seed. To restore it use `hybrid.unlock(blob, ...)` with the same factors. |
| `armour.protect(src, dst, recipient=pub)` | Byte count, new destination. Alternative argument `passphrase=p`. |
| `armour.check(path, seed=seed, original=src)` | Authenticated byte count. The original is optional. |
| `armour.restore(path, dst, seed=seed)` | Byte count after successful publication. Passphrase mode takes `passphrase=p`. |
| `signatures.create(passphrase=p)` | Protected signing identity and raw public key |
| `signatures.sign(path, locked, passphrase=p)` | Detached signature bytes |
| `signatures.verify(path, signature, public)` | True on success. Raises on failure. |
| `migrate(blob, source="aes-gcm", old_secret=old, key=new)` | Verified single-message packet |
| `vault.init(path)`, `vault.add(path, packet)`, `vault.get(path, index)` | Create archive, return numeric ID, retrieve bytes |

Use separate test keys for every purpose. Keep private material out of logs, notebooks and source control. A raw seed is a decryption credential. A previous identity remains valid after re-protection.
