# XSIAR

[![Checks on main](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml/badge.svg?branch=main&event=push)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml)
[![Desktop builds](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml/badge.svg?branch=main&event=push)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml)
[![Python packages](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml/badge.svg?branch=main&event=push)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml)
[![License checks](https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml/badge.svg?branch=main&event=push)](https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache%202.0-00796b?logo=apache&logoColor=white)](https://github.com/s-i-a-r-r/xsiar/blob/main/LICENSE)

**Protect a file or database field with 2 to 32 recipient keys. Every key is required to open it.** XSIAR runs locally on Windows, macOS and Linux. Use the desktop, terminal or XCQE application interface.

[Get started](https://github.com/s-i-a-r-r/xsiar/blob/main/START-HERE.md) · [Cookbook](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/COOKBOOK.md) · [Integrate XCQE](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/XCQE.md) · [Security](https://github.com/s-i-a-r-r/xsiar/blob/main/SECURITY.md)

**No recovery.** Losing a required key, its unlocking credential or the extra file passphrase permanently prevents access. Check the [validation record](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/VALIDATION.md) and [release requirements](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/RELEASE.md) before deployment.

![XSIAR desktop with a sample file and three recipients](https://raw.githubusercontent.com/s-i-a-r-r/xsiar/main/docs/images/desktop.png)

The [standalone XCQE library](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/STANDALONE.md) supports Python applications without installing the desktop or XSIAR native extension.

## Run XSIAR

Use Python 3.11 or later in an isolated environment. From the [main source archive](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip), use the pinned Rust toolchain to build locally.

```sh
python -m pip install ".[gui]"
xsiar demo
xsiar gui
```

Choose **Run self-test** to exercise both ciphers without personal files. **Set up keys** creates a signer and 2 to 32 recipients. The desktop defaults to three local passphrases. You can choose a compatible passkey separately for each holder. Select **Protect a file** to save a new encrypted copy. **Verify a file** checks both signatures and can compare the restored bytes with the original. Use **Open a file** with all holder files and the trusted signer’s verification key.

For an earlier installation, check `xsiar --version` before continuing. The [0.7.0 manual](https://github.com/s-i-a-r-r/xsiar/tree/v0.7.0) describes that release. Keep its reader and original files until you have [verified your migration](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/MIGRATION.md).

## Application integration

Import [xsiar.xcqe](https://github.com/s-i-a-r-r/xsiar/blob/main/src/xsiar/xcqe.py) from the installed package. Bind each protected value to its tenant, table, row, field and version. Try the [SQLite example](https://github.com/s-i-a-r-r/xsiar/blob/main/examples/xcqe_sqlite.py) or [Node.js bridge](https://github.com/s-i-a-r-r/xsiar/blob/main/examples/xcqe_node.mjs).

## Protection

Each recipient uses ML-KEM-1024 and X25519. ChaCha20-Poly1305 or AES-256-GCM protects file contents. The CLI checks ML-DSA-65 and Ed25519 signatures before opening the file. The file commands stream large inputs. The small-message API accepts up to 16 MiB after padding.

Maintained by [s-i-a-r-r](https://github.com/s-i-a-r-r) · [Apache License 2.0](https://github.com/s-i-a-r-r/xsiar/blob/main/LICENSE)
