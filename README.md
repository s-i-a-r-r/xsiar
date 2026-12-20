<p align="center"><img src="docs/images/xsiar.svg" width="100%" alt="XSIAR • All keys required • Local encryption for files and database records"></p>

<p align="center">
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml"><img alt="Checks on main" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml"><img alt="Desktop builds" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml"><img alt="Python packages" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml"><img alt="Linux wheel rebuild" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml/badge.svg?branch=main&amp;event=push"></a>
</p>
<p align="center">
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/License-Apache%202.0-00796b?logo=apache&amp;logoColor=white"></a>
  <a href="https://pypi.org/project/xsiar/"><img alt="Published on PyPI" src="https://img.shields.io/pypi/v/xsiar?logo=pypi&amp;logoColor=white&amp;label=PyPI"></a>
  <a href="START-HERE.md"><img alt="Python 3.11 and later" src="https://img.shields.io/badge/Python-3.11%2B-326c99?logo=python&amp;logoColor=white"></a>
  <a href="rust/xsiar-core"><img alt="Rust core" src="https://img.shields.io/badge/Core-Rust-273c57?logo=rust&amp;logoColor=white"></a>
</p>

# XSIAR

XSIAR encrypts files and database records locally using hybrid post-quantum key exchange. Choose **2 to 32 recipient keys**. Every selected key is required to open the protected copy. The sender signs the packet. Readers verify it with a trusted public key. The signing key cannot replace a recipient.

**[Download main ZIP](https://github.com/s-i-a-r-r/xsiar/archive/refs/heads/main.zip)** · **[Desktop builds](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml?query=branch%3Amain)** · **[Start here](START-HERE.md)** · **[Command cookbook](docs/COOKBOOK.md)** · **[XCQE library](docs/STANDALONE.md)** · **[Verify downloads](docs/RELEASE.md#signed-build-provenance)**

> [!IMPORTANT]
> **No recovery.** Losing any required key, its unlocking credential or an extra file passphrase permanently prevents access. Keep each key under separate control and test the entire workflow with disposable data.
>
> **Not independently audited.** The source on main is 0.8.0. [Release checks](docs/VALIDATION.md) remain open. If you installed [0.7.0 from PyPI](https://pypi.org/project/xsiar/0.7.0/), use its [matching guide](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/START-HERE.md) and keep that application until you have [verified your migration](docs/MIGRATION.md).

## 🖥️ Protect your first file

![XSIAR desktop showing a sample file, three public recipient bundles and a signing key](docs/images/desktop.png)

**Try it without a device.** Choose **Run self-test** in the sidebar. XSIAR uses temporary keys and a sample message. It checks both ciphers, verifies all three keys work together and rejects incomplete key sets and damaged packets. No files are saved.

1. **Set up keys.** Choose an empty private folder. Keep the three local passphrases or select 2 to 32 holders. Each holder can choose a passphrase or a [compatible passkey](docs/PASSKEYS.md) and an [expiry date](docs/KEY_LIFECYCLE.md).
2. **Protect a file.** Choose a disposable file and review the suggested destination. Check the signer, every public bundle and the cipher before confirming.
3. **Verify a file.** Confirm the signer’s public verification file through a trusted channel. Check both signatures, then compare the decrypted bytes with the original.
4. **Open a file.** Supply every holder’s private-use file, repeat any original context and complete the unlock prompts. Choose a new destination.

## 🔑 Which files can I share?

| File | Purpose | Who needs it |
| --- | --- | --- |
| `.xpk` | Signed public recipient bundle | Share with the sender |
| `.xsk` | Encrypted software key or passkey descriptor | Keep with its holder |
| `.xsign` | Private signing key | Keep with the signer |
| `.xverify` | Public verification key | Give readers an independently verified copy |
| `.xs3` | Signed, encrypted file | Deliver to the intended group |

## ⌨️ Try the terminal

[Install from main](START-HERE.md#build-from-source) and create a disposable `note.txt` in a private directory. Use different passphrases when prompted. These commands create two recipient keys and reopen a signed copy.

```sh
xsiar sign-keygen owner
xsiar keygen alice --expires 90d
xsiar keygen bob --expires 180d
xsiar seal note.txt note.xs3 --to alice --to bob
xsiar unseal note.xs3 copy.txt --key alice --key bob --trust owner
```

Compare `copy.txt` with `note.txt`. Keep the original. The [cookbook](docs/COOKBOOK.md) covers signatures, passphrases, SSH exports, file comparison and local storage.

## 🧩 Integrate XCQE

Use [`xsiar.xcqe`](src/xsiar/xcqe.py) from the installed package to protect a database field. The reader supplies the original tenant, table, row, field and version. See the [integration guide](docs/XCQE.md), [SQLite example](examples/xcqe_sqlite.py), [event capture](examples/capture.py) and [Node.js bridge](examples/xcqe_node.mjs).

## 🛡️ How protection works

| Layer | Implementation |
| --- | --- |
| Recipient keys | ML-KEM-1024 and X25519 for every holder |
| File encryption | ChaCha20-Poly1305 by default or AES-256-GCM with matching bundles |
| Signatures | The CLI verifies ML-DSA-65 and Ed25519 before decryption |
| Large files | Authenticated 64 KiB chunks with a checked final chunk |
| Visible metadata | Padded size bucket, recipient count and key fingerprints |

[Feature checklist](docs/STATUS.md) · [Documentation](docs/README.md) · [Threat model](docs/THREAT_MODEL.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

Maintained by [s-i-a-r-r](https://github.com/s-i-a-r-r) · [Apache License 2.0](LICENSE)
