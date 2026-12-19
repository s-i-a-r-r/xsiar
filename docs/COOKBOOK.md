# XSIAR cookbook

[Installation](../README.md#quick-start) · [Desktop](../START-HERE.md) · [Python API](API.md) · [Security policy](../SECURITY.md)

Use disposable files in a private working directory. Examples that read `README.md` assume you are in the repository root. Never commit the generated files.

## Choose the operation

| I need to… | Start here |
| --- | --- |
| Add a layer to a file or encrypted archive | [Armour in four commands](#armour-in-four-commands) |
| Move away from an old format | [Gradual conversion](#gradual-conversion) |
| Encrypt logs before storage | [Write-only capture](CAPTURE.md) |
| Use an SSH identity protected by a passkey or phrase | [OpenSSH identities](#openssh-identities) |
| Encrypt a string, record, JSON document or binary file | [One encrypted message](#one-encrypted-message) |
| Use an alternative to AES | Use the default ChaCha20-Poly1305 suite in `seal` |
| Send a file using one public key | [Single-recipient mode](MESSAGES.md) |
| Keep a backup across three holders | [Two-of-three recovery](#two-of-three-recovery) |

Keep an independent backup and test recovery. The custom formats still need independent cryptographic review. See [the review record](AUDIT.md) for scope and open items.

## Generate a secret locally

In **Passphrases**, choose word count and separator or character count and groups. At a private terminal, try `xsiar password --words 12 --separator hyphen` or `xsiar password --length 48 --groups lower upper digits symbols`. Save the result in a password manager. Avoid screen sharing and terminal recording.

## Armour in four commands

This example is runnable inside the repository. It only creates new files. To wrap an existing encrypted archive, substitute its path for README.md in both places.

```bash
xsiar hybrid-keygen owner --protect phrase
xsiar armour README.md sample.xsa --to owner.xhpub
xsiar check sample.xsa --identity owner.xhkey --original README.md
xsiar unarmour sample.xsa restored-copy.md --identity owner.xhkey
```

Expected result is a verified byte count. Keep the inner application's original credentials. `--protect both` adds a compatible device-backed passkey to the private key. Plaintext chunks are staged locally during restore. Work in a private directory on an encrypted volume.

| Keep private | Share after checking the fingerprint | What it does |
| --- | --- | --- |
| owner.xhkey | owner.xhpub | X-Wing hybrid recipient for Armour |
| author.xskey | author.xspub | ML-DSA-87 signer |
| alice.key | alice.pub | ML-KEM-1024 for messages and split recovery |
| lab.xssh | lab.pub | OpenSSH Ed25519 identity |

### Verify the sender

Anyone with a public recipient key can make a new encrypted packet. Sign the encrypted file to establish origin. Independently confirm the signer fingerprint, then verify the same immutable copy you plan to open.

```bash
xsiar sign-keygen author --protect phrase
xsiar sign sample.xsa author.xskey sample.sig
xsiar hash author.xspub
xsiar verify-signature sample.xsa author.xspub sample.sig
```

[Armour format and formulas](ARMOUR.md) · [Challenge rules and private judging](CHALLENGE.md)

## Gradual conversion

```mermaid
flowchart TD
    A["Trusted application version"] --> B{"Current packet?"}
    B -->|Yes| C["Verify with the current key"]
    B -->|No| D["Authenticate the declared legacy format"]
    D --> E["Seal with new credentials and reopen"]
    E --> F{"Same bytes?"}
    F -->|Yes| G["Commit if the old record is unchanged"]
    F -->|No| H["Stop and retain the original"]
    C -->|Failure| H
```

Try `python examples/gradual.py` to see an in-memory SQLite application convert old rows as they are read, write new rows in the current format and reject a damaged upgraded row. Use the [format table](MIGRATION.md) before using `migrate`. A filename extension alone cannot tell XSIAR which cipher layout a program chose.

```bash
xsiar migrate old.token upgraded.xsb --from fernet
xsiar migrate legacy.bin record.xsb --from aes-gcm --source-context invoice-42
```

## Write-only application capture

A writer needs only a public encryption key and, when required, a separate writer authentication key. Keep the private reader seed on a different machine. Each field has its own binding, fresh leaf and AES-256-GCM tag. Compression is opt-in. The reader can retain older generations without issuing them to writers.

```python
from xsiar.capture import Binding, seal_field


def capture_request(body, public_key, writer_key, unique_id):
    ids = Binding(1, "epoch-2", "leaf-" + unique_id, 42, 7, unique_id)
    return seal_field(body, public_key, ids, "request_body", auth_key=writer_key)
```

[Capture and Scuttle v0 interoperability](CAPTURE.md) · [Runnable example](../examples/capture.py)

## Vault and utilities

```bash
xsiar vault init samples.sqlite
xsiar vault add samples.sqlite sample.xsa
xsiar vault list samples.sqlite
xsiar vault get samples.sqlite 1 retrieved.xsa
xsiar vault backup samples.sqlite backup.sqlite
xsiar check retrieved.xsa --identity owner.xhkey --original README.md
xsiar hash sample.xsa --algorithm sha3_256
xsiar system
```

The vault stores small existing packets. It only checks their format marker and size at import. Authenticate every retrieved packet. Keep the database private. Open a trusted backup directly as another vault. Use `xsiar password` in a private terminal to generate a random secret. Avoid terminal recording and screenshots.


## OpenSSH identities

Create a **test** identity in a new directory. Register the public file only with an authorized test account. The `.xssh` file is private. Do not replace your current login key.

```bash
xsiar ssh-keygen lab --protect both
ssh-keygen -lf lab.pub
```

With a trusted local POSIX OpenSSH agent running, load the key temporarily and select the matching public identity.

```bash
xsiar ssh-add lab.xssh --seconds 300
ssh -o IdentitiesOnly=yes -i lab.pub user@your-test-host
```

Without an agent, `xsiar ssh-export lab.xssh lab.openssh` creates an independent password-protected OpenSSH file for `ssh -i lab.openssh`. This copy can bypass the original passkey. Use the agent path if you require passkey protection at rest. See [SSH setup, import and limits](SSH.md).

## One encrypted message

```python
from xsiar import generate_secret, seal, open_sealed

key = generate_secret()
packet = seal("Hello, world!".encode(), key=key, context=b"chat-17")
print(open_sealed(packet, key=key, context=b"chat-17").decode())
```

Preserve the random secret securely before exiting if you need to decrypt later. For the CLI, enter a long passphrase at the prompt. The second example explicitly selects AES-256-GCM.

```bash
xsiar seal README.md note.xsb
xsiar unseal note.xsb restored-note.md
xsiar seal README.md aes.xsb --cipher aes256
xsiar unseal aes.xsb restored-aes.md
```

[Messages and pipes](MESSAGES.md) covers public-key mode, the packet format and external context. Both ciphers use the XSIAR format. An arbitrary encrypted file from another application needs its original format and parameters.

## Two-of-three recovery

```python
from xsiar import decrypt, encrypt, generate_key

alice, bob, carol = [generate_key() for _ in range(3)]
recipients = [k.public_key() for k in (alice, bob, carol)]
parts = encrypt(b"Hello from XSIAR!", recipients)

message = decrypt(parts[1:], [alice, carol])
print(message.decode())  # Hello from XSIAR!
```

Each part is a byte string. Store it unchanged. Keys in this example disappear when Python exits. See [saving keys](API.md), [round trip and error handling](../examples/roundtrip.py).

## Try a file

Run this in the project root. Use unique, long test passphrases when prompted. For this local example, you hold all three keys.

```bash
xsiar keygen alice
xsiar keygen bob
xsiar keygen carol

xsiar encrypt README.md tutorial alice.pub bob.pub carol.pub
xsiar decrypt restored.md tutorial.2.xsiar tutorial.3.xsiar alice.key carol.key

python -c "from pathlib import Path as P; print(P('README.md').read_bytes() == P('restored.md').read_bytes())"
```

The last command should print `True`. Repeating these commands in the same directory will refuse existing output names.

| What you get | How to handle it |
| --- | --- |
| `alice.pub`, `bob.pub`, `carol.pub` | Share with the sender. Verify fingerprints independently. |
| `alice.key`, `bob.key`, `carol.key` | Keep private and separate. Each needs its own unlock method. |
| `tutorial.1.xsiar`, `tutorial.2.xsiar`, `tutorial.3.xsiar` | Keep in separate locations. Any two reconstruct the encrypted packet. |
| `restored.md` | Plaintext. Treat it with the same care as the original. |

## Keep backups recoverable

You can rehearse recovery without writing a plaintext file. The first command checks the payload with two private keys. The second rebuilds a missing encrypted part from the other two, without loading any key.

```bash
xsiar verify tutorial.2.xsiar tutorial.3.xsiar alice.key carol.key
xsiar repair rebuilt.1.xsiar tutorial.2.xsiar tutorial.3.xsiar
xsiar verify rebuilt.1.xsiar tutorial.2.xsiar alice.key carol.key
```

Repair checks the packet checksum. It cannot establish authenticity. Verify the repaired set with two keys and separately confirm sender identity. See the [recovery checklist](RECOVERY.md).

## Create three keys together

Run `xsiar recovery-keygen family --protect passkey` for three passkeys. Add `--protect-b both` if holder B should also enter a passphrase. See [all holder policies](PASSKEYS.md#three-holders-in-one-setup).

## Unlock a key

| Protection | Command | Best fit |
| --- | --- | --- |
| Passphrase | `xsiar keygen alice` | A local terminal, including headless Linux |
| Passkey | `xsiar keygen bob --protect passkey` | A desktop with a compatible browser and authenticator |
| Both required | `xsiar keygen carol --protect both` | A holder who wants a separate phrase and device verification |

The operating system or authenticator offers **Face ID, fingerprint, device PIN or another approved method**. XSIAR requests user verification and a WebAuthn PRF output. It never asks for a scan, a biometric template or the device PIN. A regular passkey without PRF support cannot unlock a key. There is no silent fallback.

The policy applies to each private key separately. With one passkey-protected key and two phrase-only keys, the two phrase-only holders can recover the file together. To require device verification in **every** possible pair, protect at least two distinct keys with `passkey` or `both`. When changing protection, always specify `--protect` so the CLI cannot choose a weaker policy for you. See [device setup and recovery planning](PASSKEYS.md).

## How two-of-three recovery works

```mermaid
flowchart TD
    A["Any two file parts"] --> B["Rebuild encrypted packet"]
    C["Any two unlocked private keys"] --> D["Recover the pair secret"]
    B --> D
    D --> E["Authenticate the wrapped root and phase table"]
    E --> F["Derive the file key and check the payload tag"]
    F -->|Valid| G["Write a new plaintext file"]
    F -->|Invalid| H["Reject without writing plaintext"]
```

- **Key distribution** uses ML-KEM-1024 and HKDF-SHA-512. Three separate pairs each receive an encrypted copy of one random root.
- **File integrity** uses ChaCha20-Poly1305. Anyone with all three public keys can create a replacement packet. Verify sender identity separately.
- **Loss recovery** uses XOR parity. Splitting files adds availability. It provides no independent confidentiality.
- **Simulation** encodes a token as a table of phase exponents. Run the [optional simulator](../tools/quantum_check.py) to check the ideal equations. The normal CLI uses ordinary bytes.

## Commands and limits

| Command | Purpose |
| --- | --- |
| `xsiar demo` | Test all nine key and part pairings |
| `xsiar fingerprint alice.pub` | Display the SHA-256 public key fingerprint |
| `xsiar relock alice.key alice-new.key --protect both` | Change protection while preserving the public key. Older copies still work. |
| `xsiar --help` | List commands |
| `xsiar --version` | Check the installed release |

XSIAR streams split files above 16 MiB in 4 MiB blocks. Armour streams 1 MiB chunks. Both file formats encode lengths up to 2⁶⁴ − 1 bytes. Free space, OS and filesystem limits apply. Messages, XSB conversion and the in-memory split API retain a 16 MiB plaintext limit. The 0.4.0a1 streaming test reached 1 TiB. The disk test covered 5 GiB plus one byte. The vault accepts packets up to 16 MiB plus 1,638 bytes. The CLI needs a local filesystem supporting hard links for safe output creation. The Python bytes API has no filesystem requirement. Both unlocked private keys enter the same process during decryption. There is no distributed approval service.

## Explore the repository

| Path | Contents |
| --- | --- |
| [src/xsiar](../src/xsiar) | Library, command-line interface and local passkey integration |
| [examples](../examples) | Runnable round trip, private-key protection and device enrollment |
| [tests](../tests) | Recovery, input validation, tampering, browser bridge and filesystem tests |
| [docs/FORMAT.md](FORMAT.md) | Equations, packet format and compatibility |
| [docs/VALIDATION.md](VALIDATION.md) | Tests actually run and remaining hardware checks |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup and checks |
| [docs/RELEASE.md](RELEASE.md) | GitHub, TestPyPI and PyPI setup |

[Apache License 2.0](../LICENSE) · [Change history](../CHANGELOG.md) · [Security policy](../SECURITY.md)
