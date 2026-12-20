# 16 · Migrate older encrypted files

[Watch 00:46](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-16-Migrate-older-encrypted-files.mp4) · [Subtitles](XSIAR-16-Migrate-older-encrypted-files.srt) · [Reference](../MIGRATION.md) · [All guides](README.md)

These are separate examples. For AES-CCM, AES-GCM-SIV, ChaCha20-Poly1305, RSA-OAEP-SHA256 and historical files, check the [format and credential table](../MIGRATION.md) before conversion. For an exact export, use guide 04.

### 00:00 · Preserve the source

Keep your old app and keys. Work on an encrypted volume. If available, select a trusted plaintext SHA-256 file.

### 00:07 · Choose the format

For XSA, choose the original password and any required identity. XSB needs the original key or password for its mode.

### 00:15 · Select a source key

For Fernet, select the original 44-byte encoded key without a trailing newline. The new keys go in the next section.

### 00:23 · Convert a message

For AES-GCM, match the nonce, ciphertext and tag layout. Use the original associated text. Check the format guide first.

```sh
xsiar migrate-file old.bin converted.xs3 --from aes-gcm --old-identity raw.key --source-context invoice --to a --to b --key a --key b
```

### 00:31 · Read a split archive

For two historical parts, supply both old key files. The result is plaintext. Use a private destination.

```sh
xsiar legacy-read file.1.xsiar plain --part file.2.xsiar --key a.key --key b.key
```

### 00:38 · Protect the restored file

Use your new keys to seal and compare. Keep the originals until you test a full reopen. Unsupported formats need the old app.

```sh
xsiar migrate-file plain restored.xs3 --to a --to b --key a --key b
```

[All videos](README.md) · [Next guide](XSIAR-17-Protect-an-OpenSSH-export.md)
