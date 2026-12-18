# Gradual migration and compatibility

## Decide what to preserve

| Situation | How to proceed | What you need later |
| --- | --- | --- |
| Existing application must still read the file | Armour the exact file or a consistent database export | XSIAR reader and original application |
| Retire a supported old format | Verify and re-encrypt its content with migrate | New key and matching context |
| Retire an unsupported format | Obtain an authenticated export through its own tool, check against an independent trusted digest, then migrate | New key and matching context |
| Older SSH RSA identity | Create a new Ed25519 identity, authorize the new public key, test a second session, then follow the server's revocation process | Verified new login and a recovery route |
| Active disk, TLS service, live database or cloud KMS | Upgrade with that platform's supported procedures. Armour a closed export if useful. | Platform-specific credentials and recovery plan |

An outer layer cannot invalidate a leaked inner copy. Treat old versions, replicas and snapshots as part of the migration. Preserve backups until a separate recovery rehearsal and an explicit retention decision. XSIAR has no background scanner or deletion command.

## Exact import profiles

| Input | What is accepted |
| --- | --- |
| aes-gcm, aes-ccm, aes-gcm-siv, chacha20-poly1305 | Raw 12-byte nonce, ciphertext, 16-byte tag. Enter the original key as hex at the private CLI prompt. Python takes raw bytes. The original authenticated data must match exactly. |
| fernet | One canonical URL-safe Base64 token without surrounding whitespace. Provide its original URL-safe Fernet key. For archival data only. No expiry enforcement or identity verification. |
| xsb | A previous XS-BOX01 packet. CLI accepts its original phrase or --old-identity. Python also accepts the raw shared secret. |
| rsa-oaep-sha256 | Python only. One raw RSA ciphertext, SHA-256, MGF1-SHA256 and empty label. Supply the unlocked private key object as old_secret. A valid ciphertext alone does not establish the sender. |
| verified-export | Plain bytes from a separate trusted export. Supply the independently trusted original SHA-256 as 32 bytes in Python or a file containing 64 hex digits on the CLI. |
| Scuttle v0 | Use the [field adapter](CAPTURE.md) with the original binding and reader credentials. Re-seal a verified field through the application in memory. |
| OpenSSH Ed25519 | Use [ssh-import](SSH.md). The old key remains valid. |

The migration destination uses XS-BOX01. Its plaintext limit is 16 MiB. Select a new phrase or --new-identity, which takes a protected ML-KEM-1024 private key so the new packet can be opened and compared before publication. In Python a separate random key is also available. Default output context inherits the input context. Use --context to set a new nonempty public binding. Do not put secrets in command arguments. A public key recipient does not provide sender verification. Sign sensitive test outputs separately.

```bash
xsiar keygen next --protect both
xsiar migrate legacy.bin next.xsb --from aes-gcm --new-identity next.key --source-context row-7
xsiar unseal next.xsb recovered.bin --identity next.key --context row-7
xsiar migrate old.token new.xsb --from fernet
xsiar migrate export.bin checked.xsb --from verified-export --digest-file trusted.sha256
```

## Transition without a flag day

Run `python examples/gradual.py`. This in-memory SQLite demonstration reads old AES-GCM rows, writes new records only in XSIAR, checks the old tag, compares the new plaintext byte for byte, then commits the new value only if the source version and bytes still match. A second read uses the new format. A corrupted current record fails even if a good legacy copy remains. The example retains both versions in the database and trusts its version column. A real service needs trusted migration state and explicit anti-rollback controls outside attacker-writable storage.

1. Inventory versions, readers, key custodians and retention. Pin the expected old decoder per record class.
2. Deploy readers for both versions. Write new rows only with the new policy.
3. Start with non-sensitive samples. Compare recovered bytes, record versions and counts. Never log keys or messages.
4. Upgrade on authorized reads or through a controlled maintenance process. Stop on any mismatch. Restore a previous version only through a separate authorized recovery path.
5. Rehearse an independent restore before any retirement decision. Rotate exposed credentials separately.

## Reference projects and boundaries

[Enigma](https://github.com/baderouaich/Enigma) documents file and text workflows, desktop utilities, a local database and multiple cipher families. XSIAR can preserve an Enigma encrypted file or consistent SQLite export as opaque bytes. It does not parse Enigma's private container layout or promise that a raw AES-GCM importer can decode it. For direct conversion, use the original tool and the verified export route. Keep indispensable inner credentials.

[Scuttle](https://github.com/Continuum-AI-Corp/scuttle) documents hybrid write-only log capture. Its v0 field format has a dedicated adapter. Files created with Armour have a separate layout.

XSIAR omits new encryption with IDEA, Blowfish, TripleDES, XOR and the other Enigma-only modes. It does not implement Camellia, Serpent or Twofish containers, the entire legacy digest catalogue, hardware diagnostics, or transparent SSH protocol negotiation. Use Armour with any of their file exports. There is no automatic decoder fallback or universal encrypted file detector.

[NIST crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) · [AEAD](https://cryptography.io/en/latest/hazmat/primitives/aead/) · [Fernet](https://cryptography.io/en/latest/fernet/)
