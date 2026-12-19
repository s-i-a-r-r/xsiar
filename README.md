# XSIAR: Hybrid Post-Quantum File Encryption (All Keys Required)

XSIAR encrypts files and database records for groups of 2 to 32 recipients. Every recipient key is required to read the data. The sender signs each packet using ML-DSA-65 and Ed25519. Recipients verify both signatures against an independently trusted public key before decryption.

**Not audited.** This v3 development branch is for evaluation with disposable data. The existing desktop release uses a different format. Do not replace your working installation with this build.

## Before you start

**Losing any one recipient key permanently loses access.** The same applies if you forget an additional passphrase. No administrator, developer or service can supply a missing key. Each owner is responsible for individual backups. Every extra copy needs protection. Read [No recovery](docs/NO_RECOVERY.md) and [Key management](docs/KEY_MANAGEMENT.md) before creating real keys.

## Try a disposable file

Use a clean virtual environment with Python 3.11 or newer and the pinned Rust toolchain. Install the branch with `python -m pip install .` from the repository root. Create a sample named example.txt in a private folder. In that folder, run these five commands. Choose unique passphrases when prompted.

```sh
xsiar sign-keygen owner
xsiar keygen alice --expires 90d
xsiar keygen bob --expires 90d
xsiar seal example.txt example.xs3 --to alice.xpk --to bob.xpk --sign owner.xsign
xsiar unseal example.xs3 copy.txt --key alice.xsk --key bob.xsk --trust owner.xverify
```

Compare copy.txt to the original. The signing owner certifies both recipients in this example. In a real group, store private keys separately. Exchange only signed public bundles and authenticated verification keys. Use [passkeys](docs/PASSKEYS.md) where a compatible provider supports PRF.

For three passkeys in one session, use `xsiar enroll-group team` after creating the signer. Read the [three-key example](docs/KEY_MANAGEMENT.md#three-keys-in-one-session) to mix browser, software and hardware passkey methods or set different expiry times. Generate a new local password using `xsiar password --words 16` in a private terminal.

## What is protected

| Property | How it works |
| --- | --- |
| Recipient access | Every recipient contributes an ML-KEM-1024 and X25519 exchange. All contributions enter the same key schedule. |
| Content | ChaCha20-Poly1305 is the default. AES-256-GCM uses a separate suite ID. |
| Origin | The CLI requires a trusted hybrid signer. Only the explicit unsigned research API omits attribution. |
| Records | A required external context binds a record to a tenant, table, row, field and version. |
| Size | Padding obscures exact size within a bucket. Recipient count, fingerprints and padded size remain visible. |

Use `xsiar inspect example.xs3` for an untrusted count. Use `xsiar verify example.xs3 --trust owner.xverify` for signature verification. Neither command needs private keys. The CLI streams large files and stages output before publication. Leave enough free space for temporary files.

## Integration

The Python package exposes encrypt, decrypt, encrypt_record and decrypt_record. Small packets use the Rust implementation through PyO3. The Python reference supports independent compatibility tests. Raw keys have no expiry metadata. Use signed bundles and current revocation lists for policy enforcement. See [lifecycle](docs/KEY_LIFECYCLE.md), [migration](docs/MIGRATION.md), [format](docs/FORMAT.md), [design](docs/DESIGN.md) and [threat model](docs/THREAT_MODEL.md).

Author s-i-a-r-r. Distributed under the [Apache License 2.0](LICENSE).
