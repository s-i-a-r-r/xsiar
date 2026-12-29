# XSIAR

Encrypt files and database records locally with 2 to 32 recipient keys. **Every selected key is required.** Use the command line, optional desktop app or the XCQE Python API.

**Upgrading from 0.7.0?** Keep your old installation, keys and original files. The packet format and key policy have changed. Try 0.8.2 in a separate environment and follow the [migration guide](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/MIGRATION.md). Check that the restored file matches the original before relying on it.

## New in 0.8.2

This patch adds citation details and removes Pillow from the desktop packaging tools. The file format and the all-keys requirement are unchanged.

Since 0.8.1, XSIAR overwrites selected temporary key buffers automatically, including on errors. The desktop clears generated passphrases from the result field after 60 seconds. Clipboard copies remain. Run `xsiar memory-check` to verify a disposable buffer. [See the limits](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/THREAT_MODEL.md#automatic-secret-cleanup).

Upgrading from 0.8.0 or 0.8.1 requires no new keys or file conversion. Use `python -m pip install --upgrade "xsiar[gui]==0.8.2"` in your virtual environment.

## Get started

Use Python 3.11 or later. In a new virtual environment, install the desktop and run the self-test with disposable data.

```sh
python -m pip install "xsiar[gui]==0.8.2"
xsiar memory-check
xsiar demo
xsiar gui
```

For the terminal and library alone, install `xsiar==0.8.2`. The optional extras are `gui`, `fido2`, `nfc` and `ssh`. Passkeys need a compatible authenticator and provider. A credential used to log in to another site is not an XSIAR recipient.

[Watch the 23 subtitled guides](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/videos/README.md) · [Cookbook](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/COOKBOOK.md) · [XCQE integration](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/XCQE.md) · [Report a security concern](https://github.com/s-i-a-r-r/xsiar/security/policy)

![Choose a task in XSIAR](https://raw.githubusercontent.com/s-i-a-r-r/xsiar/main/docs/images/choose.svg)

1. **Set up keys.** Start with three local passphrases. Give each holder a different secret. Share the public files and protect the private ones.
2. **Protect a file.** Choose a signer and all intended public recipients. Save any required context exactly.
3. **Verify and open.** Confirm the signer's verification key independently. Compare the decrypted bytes to the original with all private keys.

**No recovery.** Losing one required key or the optional additional passphrase permanently prevents decryption. Store each key separately and protect every copy.

## Choose your edition

| Edition | Availability | Advantage |
| --- | --- | --- |
| Python | This PyPI package | One XSIAR wheel for Windows, Linux and macOS with compatible dependencies. Includes automatic cleanup of selected secret buffers. |
| Rust core | [GitHub evaluation builds](https://github.com/s-i-a-r-r/xsiar/blob/main/START-HERE.md#rust-edition) | Clears selected native secret buffers and lets other Python threads run during core operations. Native release review remains open. |

Both editions use the same encryption algorithms and packet format. [Compare editions](https://github.com/s-i-a-r-r/xsiar#choose-your-edition).

## What this package contains

The PyPI edition uses the Python protocol implementation with `cryptography==51.0.1`. It includes the desktop interface, terminal, streaming and record APIs. It does not bundle the project's Rust extension or require Cargo when compatible dependency wheels are available. Immutable strings and copies inside libraries can remain in memory.

ML-KEM-1024 and X25519 establish each contribution. ChaCha20-Poly1305 or AES-256-GCM encrypts the contents. Signed packets require ML-DSA-65 and Ed25519. The file commands stream data. The small-message API accepts up to 16 MiB after padding. File size buckets, recipient counts and fingerprints remain visible.

[Design](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/DESIGN.md) · [Model scope](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/FORMAL.md) · [Validation and limitations](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/STATUS.md)

Maintained by [s-i-a-r-r](https://github.com/s-i-a-r-r) · [Apache License 2.0](https://github.com/s-i-a-r-r/xsiar/blob/main/LICENSE)

## Citation

Ramakrishnan, S. A. (2026). *XSIAR* (Version 0.8.2) [Computer software]. PyPI. https://pypi.org/project/xsiar/0.8.2/
