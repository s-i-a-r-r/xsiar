# XSIAR

**Signed local file and database encryption for groups of 2 to 32 recipients. Every key is required.**

[Getting started](https://github.com/s-i-a-r-r/xsiar/blob/main/START-HERE.md) · [Application integration](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/XCQE.md) · [Desktop](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml) · [Security](https://github.com/s-i-a-r-r/xsiar/blob/main/SECURITY.md)

![XSIAR file protection](https://raw.githubusercontent.com/s-i-a-r-r/xsiar/main/docs/images/desktop.png)

This is the **v3 evaluation package**. It has no independent cryptographic audit. Try disposable data only. The published 0.7.0 package has a different file format and commands. Use the [0.7.0 documentation](https://github.com/s-i-a-r-r/xsiar/tree/v0.7.0) for that version.

## Try it locally

Install a matching v3 wheel into an isolated Python environment or build the repository with its pinned Rust toolchain and Python 3.11 or later. Run these commands from the repository root.

```sh
python -m pip install ".[gui]"
xsiar demo
xsiar gui
```

The desktop guides you through creating a signer and three recipients, protecting a file, verifying signatures and comparing a restored copy. Install the fido2 extra to access supported USB security keys. PRF support and user verification are required. Device compatibility varies.

## Application developers

Import `xsiar.xcqe` from the installed package. A writer holds signed public bundles and a signing credential. A reader supplies every private key and an independently trusted signer. The record API binds each encrypted value to its tenant, table, row, field and version. See the [SQLite](https://github.com/s-i-a-r-r/xsiar/blob/main/examples/xcqe_sqlite.py) and [Node.js](https://github.com/s-i-a-r-r/xsiar/blob/main/examples/xcqe_node.mjs) examples.

V3 combines ML-KEM-1024 and X25519 for each recipient. ChaCha20-Poly1305 or AES-256-GCM protects file contents. The CLI verifies ML-DSA-65 and Ed25519 signatures before decryption. The file commands stream large inputs. The small-message API accepts up to 16 MiB after padding.

**There is no recovery.** Losing one required key, a necessary credential or the optional extra passphrase permanently prevents access. Protect individual backups and test on disposable data.

Author s-i-a-r-r · [Apache License 2.0](https://github.com/s-i-a-r-r/xsiar/blob/main/LICENSE)
