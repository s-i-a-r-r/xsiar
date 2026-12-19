<p align="center"><img src="https://raw.githubusercontent.com/s-i-a-r-r/xsiar/main/src/xsiar/icon.png" width="88" alt="XSIAR"></p>

# XSIAR

[Maintained by s-i-a-r-r](https://github.com/s-i-a-r-r) · [Repository](https://github.com/s-i-a-r-r/xsiar)

**Protect files and key exports with two-of-three recovery or a single Armour copy.**

**Build with XCQE** · [Core encryption file](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/src/xsiar/xcqe.py) · [Integration guide](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/XCQE.md) · [SQLite](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/examples/xcqe_sqlite.py) · [Node.js](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/examples/xcqe_node.mjs)

XSIAR combines three ideas in one [file format](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/FORMAT.md). The cubic phase calculation and three-carrier model produce an authenticated table. The recovered symbols enter the file key derivation. Pairwise ML-KEM-1024 secrets let two holders unlock that key. ChaCha20-Poly1305 encrypts the data. The first two calculations run as a classical simulation. The post-quantum component is ML-KEM. The custom combination has no independent security proof.

XSIAR runs locally with Python 3.11 or later and cryptography 51.0.1 or later. It includes a terminal program and an optional Qt desktop interface.

Install the desktop extra with `python -m pip install "xsiar[gui,ssh,capture]==0.7.0"` and start it with `xsiar gui`.

[Download XSIAR 0.7.0 for Windows, macOS or Linux](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.7.0). The unsigned launchers download the runtime on first use.

Keep independent backups and verify recovery. Independent cryptographic review is still pending.

## Create three protected recovery pairs

Use `xsiar recovery-keygen team --protect passkey` to enroll three distinct credentials. To require an extra passphrase on B and a passphrase alone on C, add `--protect-b both --protect-c phrase`. Each device prompt needs a compatible local WebAuthn PRF provider and explicit user approval. Keep the private files and matching factors. [Recovery setup](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/docs/PASSKEYS.md)

## Try it without creating files

```bash
python -m pip install "xsiar[ssh]==0.7.0"
xsiar demo
```

```python
from xsiar import generate_key, encrypt, decrypt

a, b, c = [generate_key() for _ in range(3)]
parts = encrypt(b"Hello from XSIAR!", [k.public_key() for k in (a, b, c)])
print(decrypt(parts[1:], [a, c]).decode())
```

## Protect a file or an already encrypted export

```bash
xsiar hybrid-keygen owner --protect phrase
xsiar armour sample.bin sample.xsa --to owner.xhpub
xsiar check sample.xsa --identity owner.xhkey --original sample.bin
xsiar unarmour sample.xsa recovered.bin --identity owner.xhkey
```

The outer container uses X-Wing hybrid HPKE and authenticated 1 MiB chunks. Keep the original reader and passwords for the inner file. Use a separate signature to verify origin. An earlier version processed a 1 TiB stream. On-disk testing covers 5 GiB plus one byte.

Optional extras are gui for the Qt desktop, capture for Scuttle v0 field records and ssh for encrypted OpenSSH key import and export. With the GUI extra installed, run `xsiar gui`. Run `xsiar migrate --help` for exact import options. See the [guide](https://github.com/s-i-a-r-r/xsiar/tree/main/docs) for verification, conversion, signed challenges and the full security model.

## Encrypt bytes in an application

```python
from xsiar import generate_secret, seal, open_sealed

key = generate_secret()
packet = seal(b"private record", key=key, context=b"record-17")
assert open_sealed(packet, key=key, context=b"record-17") == b"private record"
```

Keep your key securely. ChaCha20-Poly1305 is the default. Use `cipher="aes256"` for AES-256-GCM. The CLI equivalents are `xsiar seal note.txt note.xsb` and `xsiar unseal note.xsb restored.txt`. XSIAR packets have their own format.

## Protect an OpenSSH identity

```bash
xsiar ssh-keygen lab --protect both
ssh-keygen -lf lab.pub
xsiar ssh-add lab.xssh --seconds 300
```

Register only lab.pub with the intended test server. The agent path needs POSIX OpenSSH and a running trusted local agent. The ssh extra supplies bcrypt for encrypted OpenSSH import and export. An exported copy has a separate password and no passkey requirement. Ed25519 is conventional SSH authentication. No server-side XSIAR support is required.

## Try a split file

Use a new directory. Create a disposable file named `note.txt`. Choose a different long passphrase for each key.

```bash
xsiar keygen alice
xsiar keygen bob
xsiar keygen carol
xsiar encrypt note.txt sample alice.pub bob.pub carol.pub
xsiar decrypt restored.txt sample.1.xsiar sample.3.xsiar alice.key bob.key
```

XSIAR streams split files above 16 MiB in 4 MiB blocks. Armour streams 1 MiB chunks. Both file formats encode lengths up to 2⁶⁴ − 1 bytes. Free space, OS and filesystem limits apply. Messages, XSB conversion and the in-memory split API retain a 16 MiB plaintext limit. Outputs require a local filesystem supporting hard links.
Keys and parts need independent custody. Both unlocked private keys enter one process.
Anyone holding the three public keys can create a new packet. Sender identity is outside the format.

## Check backups

```bash
xsiar verify sample.1.xsiar sample.3.xsiar alice.key bob.key
xsiar repair rebuilt.2.xsiar sample.1.xsiar sample.3.xsiar
xsiar verify sample.1.xsiar rebuilt.2.xsiar alice.key bob.key
```

The first and last commands decrypt in memory without writing plaintext. Repair needs no keys and checks only public consistency. Always verify after repair. Use `xsiar relock alice.key new.key --protect both` to change protection. The original key still works.

## Device verification

`xsiar keygen dana --protect both` requires a long passphrase and a passkey.
Use `--protect passkey` for a passkey alone. Use `--protect phrase` on headless Linux.
Passkeys require a trusted local browser and a WebAuthn authenticator with PRF support.
The device chooses user verification, which may be Face ID, fingerprint or device PIN.
The application receives a derived secret and does not capture biometrics.
The local bridge trusts the host, browser and localhost applications. Keep a separate recovery path.

## Design

ML-KEM-1024 establishes secrets for each recipient. HKDF-SHA-512 derives pair keys.
ChaCha20-Poly1305 protects a randomly generated root and authenticates the file.
Argon2id protects passphrase-based private keys. A simulated phase table is included
for compatibility. It has no established security benefit. XOR parity recovers one missing file part.

Apache-2.0 license. Run `python -m xsiar --help` for commands.
