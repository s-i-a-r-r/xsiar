# XSIAR

Encrypt files and database records locally with 2 to 32 recipient keys. **Every selected key is required.** Use the command line, optional desktop app or the XCQE Python API.

**Upgrading from 0.7.0?** Keep your old installation, keys and original files. The packet format and key policy have changed. Try 0.8.0 in a separate environment and follow the [migration guide](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/MIGRATION.md). Check that the restored file matches the original before relying on it.

## Get started

Use Python 3.11 or later. In a new virtual environment, install the desktop and run the self-test with disposable data.

```sh
python -m pip install "xsiar[gui]==0.8.0"
xsiar demo
xsiar gui
```

For the terminal and library alone, install `xsiar==0.8.0`. The optional extras are `gui`, `fido2`, `nfc` and `ssh`. Passkeys need a compatible authenticator and provider. A credential used to log in to another site is not an XSIAR recipient.

[Watch the four captioned guides](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/videos/README.md) · [Cookbook](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/COOKBOOK.md) · [XCQE integration](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/XCQE.md) · [Report a security concern](https://github.com/s-i-a-r-r/xsiar/security/policy)

![Choose a task in XSIAR](https://raw.githubusercontent.com/s-i-a-r-r/xsiar/main/docs/images/choose.svg)

1. **Set up keys.** Start with three local passphrases. Give each holder a different secret. Share the public files and protect the private ones.
2. **Protect a file.** Choose a signer and all intended public recipients. Save any required context exactly.
3. **Verify and open.** Confirm the signer's verification key independently. Compare the decrypted bytes to the original with all private keys.

**No recovery.** Losing one required key or the optional additional passphrase permanently prevents decryption. Store each key separately and protect every copy.

## What this package contains

The PyPI edition uses the Python protocol implementation with `cryptography==51.0.1`. It includes the desktop interface, terminal, streaming and record APIs. It does not bundle the project's Rust extension or require Cargo when compatible dependency wheels are available. Python cannot guarantee erasure of secrets from memory.

ML-KEM-1024 and X25519 establish each contribution. ChaCha20-Poly1305 or AES-256-GCM encrypts the contents. Signed packets require ML-DSA-65 and Ed25519. The file commands stream data. The small-message API accepts up to 16 MiB after padding. File size buckets, recipient counts and fingerprints remain visible.

[Design](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/DESIGN.md) · [Model scope](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/FORMAL.md) · [Validation and limitations](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/STATUS.md)

Maintained by [s-i-a-r-r](https://github.com/s-i-a-r-r) · [Apache License 2.0](https://github.com/s-i-a-r-r/xsiar/blob/main/LICENSE)
