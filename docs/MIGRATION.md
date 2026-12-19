# Importing old packets

Version 3 replaces the old 2-of-3 archive format with an all-keys-required packet. There is no automatic fallback. The isolated legacy-read command accepts an original XSIAR01! or XSIAR02! packet, or two XS-PART1 files via --part. Use the two corresponding historical encrypted PKCS#8 or password-protected XS-KEY02 keys. This command cannot write the old format.

1. Work in a private folder. Preserve the old archive and keys.
2. Run `xsiar legacy-read file.1.xsiar plain --part file.2.xsiar --key a.key --key b.key`. This writes authenticated plaintext. Protect it.
3. Generate new signed v3 identities and seal the exported file. Reopen with every v3 identity, verify the bytes and handle the plaintext according to your storage policy.

Framed archives, older record formats and old device-protected keys require the original application to export plaintext first. Do not overwrite your only working installation.

## Moving an export from another product

Use **Migrate a copy** on the desktop or `migrate-file` in the terminal. Use a local, authorized export. Choose the exact-bytes option when you want to preserve the original application format, including its existing password protection. This works with arbitrary regular files. It does not convert credentials to interchangeable login keys.

For example, after creating two v3 holders named a and b and a signer named owner, run the following command. Both private keys are required to verify the new copy before it is published.

```sh
xsiar migrate-file id_ed25519 identity.xs3 --to a --to b --key a --key b
```

The new .xs3 file contains the exact exported bytes. You still need the original application's credentials. Select the private key and public key separately to archive both. A token export is a sensitive secret. Never paste it into the command line. Non-exportable TPM, hardware-token and provider passkeys must stay with their original providers. Register replacements through each account's own controls.

| Existing format | How to migrate |
| --- | --- |
| SSH, RSA, certificate, token, keystore, password-protected ZIP | Use the default export mode. Optionally supply `--digest-file` containing the independently trusted plaintext SHA-256 as hex. |
| 0.7 Armour (.xsa) | Use `--from xsa --old-password`. For a password-protected X-Wing identity also supply `--old-identity holder.xhkey`. |
| 0.7 envelope (.xsb) | Use `--from xsb` with the original 32-byte key file, the original password prompt, or both the legacy private ML-KEM file and its password prompt according to the original source mode. |
| AES-GCM, AES-CCM, AES-GCM-SIV, ChaCha20-Poly1305 | The supported input is 12-byte nonce followed by ciphertext and 16-byte tag. Use the lowercase format name and `--old-identity` with the raw symmetric key. Supply exact UTF-8 associated data using `--source-context`. |
| Fernet | Use `--from fernet` with the original 44-byte encoded key file. Do not append a newline. |
| RSA-OAEP-SHA256 | Use `--from rsa-oaep-sha256` with the matching PEM or OpenSSH private key. MGF1 must use SHA-256 and the label must be empty. This reads one ciphertext, not arbitrary RSA-based containers. |

The old-identity option expects a private local file with strict permissions. Use `--old-password` for an interactive source password prompt. Use `--context` to select the new packet context separately. Converted messages are bounded to 16 MiB. Armour conversion and exact exports can stream. Conversion and comparison use private temporary files that may contain plaintext. Use an encrypted working volume with enough free space.

### Command changes from 0.7

`armour` and `encrypt` now invoke v3 seal. `unarmour` and `decrypt` invoke v3 unseal. The old flag syntax, single-credential output, part repair and older access policies are deliberately unavailable for new files. Existing .xsa and .xsb files use the migration command. Keep the original 0.7 application for unsupported legacy device identities, custom capture logs or framed archives. The [original manual](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/README.md) remains available.
