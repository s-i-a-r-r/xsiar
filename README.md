<p align="center"><img src="docs/images/xsiar.svg" width="100%" alt="XSIAR • All keys required • Local encryption for files and database records"></p>

<p align="center">
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml"><img alt="Checks on main" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/reference.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml"><img alt="Desktop builds" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml"><img alt="Release package checks" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml"><img alt="Linux wheel rebuild" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/rebuild.yml/badge.svg?branch=main&amp;event=push"></a>
</p>
<p align="center">
  <a href="https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml"><img alt="License checks on main" src="https://github.com/s-i-a-r-r/xsiar/actions/workflows/license.yml/badge.svg?branch=main&amp;event=push"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/License-Apache%202.0-00796b?logo=apache&amp;logoColor=white"></a>
  <a href="https://pypi.org/project/xsiar/"><img alt="Published on PyPI" src="https://img.shields.io/pypi/v/xsiar?logo=pypi&amp;logoColor=white&amp;label=PyPI"></a>
  <a href="START-HERE.md"><img alt="Python 3.11 and later" src="https://img.shields.io/badge/Python-3.11%2B-326c99?logo=python&amp;logoColor=white"></a>
  <a href="START-HERE.md#rust-edition"><img alt="Rust builds on GitHub Actions" src="https://img.shields.io/badge/Rust-GitHub%20builds-273c57?logo=rust&amp;logoColor=white"></a>
</p>

# XSIAR

XSIAR encrypts files and database records locally. Choose **2 to 32 recipient keys**. Every selected key is required to open the encrypted copy. Use the desktop, terminal or [XCQE library](docs/STANDALONE.md).

**[Install the Python edition](START-HERE.md#python-edition)** · **[Explore Rust builds](START-HERE.md#rust-edition)** · [Verify a download](docs/RELEASE.md#signed-build-provenance) · [Release status](docs/STATUS.md) · [Protocol checks](docs/FORMAL.md) · [Citation](#citation)

## Choose your edition

**For most users, start with Python.** Both editions use the same file format, encryption algorithms and all-keys rule. You can [exchange files and records](https://github.com/s-i-a-r-r/xsiar/actions/workflows/portable.yml?query=branch%3Amain) between them with the same keys and context.

| XSIAR 0.8.1 | Python · Portable | Rust · Native core |
| --- | --- | --- |
| Availability | **[Python on PyPI](https://pypi.org/project/xsiar/0.8.1/)** | **GitHub builds only** · [Source](rust/xsiar-core) · [Wheels](https://github.com/s-i-a-r-r/xsiar/actions/workflows/wheels.yml?query=branch%3Amain) · [Desktop](https://github.com/s-i-a-r-r/xsiar/actions/workflows/desktop.yml?query=branch%3Amain) |
| Best for | Installing the app, scripting and adding XCQE to a Python project | Evaluating the compiled core or integrating it into a Rust project |
| Main advantage | One XSIAR wheel across platforms. No local compiler when dependency wheels are available. | Clears selected secret buffers after use and lets other Python threads run during core operations. |
| Platforms | Tested on Windows, macOS and Linux with Python 3.11–3.13 | Windows x64, macOS Intel and Apple silicon, Linux x64 |
| Limits | XSIAR overwrites selected temporary key buffers. Python and library copies may remain. | Python copies can remain. The [native release review](docs/STATUS.md) is still open. |

Both offer the desktop, terminal and `xsiar.xcqe` API. The Rust edition uses a compiled extension inside the Python application. [Compare downloads and check your installation](START-HERE.md).

> **No recovery.** Losing any required key, unlocking credential or additional file passphrase permanently locks the encrypted copy. Keep the original until you have reopened and compared the copy.

## Automatic secret cleanup

XSIAR 0.8.1 builds clear temporary key buffers automatically when an operation finishes or raises an error. The desktop also clears generated passphrases from the result field after 60 seconds. Run `xsiar memory-check` or choose **Run self-test** to check a disposable buffer. [What gets cleared](docs/THREAT_MODEL.md#automatic-secret-cleanup) · [Get the updated build](START-HERE.md#automatic-secret-cleanup)

Upgrading from 0.8.0? Run `python -m pip install --upgrade "xsiar[gui]==0.8.1"` in your existing Python environment. No changes to keys or encrypted files are required.

## Install the Python edition

Use a new Python 3.11+ virtual environment. For the terminal and library alone, install `xsiar==0.8.1` and skip the GUI command.

```sh
python -m pip install "xsiar[gui]==0.8.1"
xsiar demo
xsiar gui
```

## 🎬 Watch the 23 subtitled guides

**[Start with installation](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-05-Install-and-run-your-first-test.mp4)** · [All videos, transcripts and commands](docs/videos/README.md) · [Offline playlist](docs/videos/XSIAR.m3u8)

Select any animated preview to open the full video. Each guide includes English subtitles and a separate caption file. New to XSIAR? Start with guide 05, then follow 01–03.

[Desktop](#desktop-essentials) · [Passphrases and devices](#setup-and-devices) · [Files and keys](#files-and-keys) · [Migration and automation](#migration-and-automation) · [Developer tools](#developer-tools)

### Desktop essentials

| **01 · Set up three keys** | **02 · Protect a file** |
| :--- | :--- |
| [![Set up three keys, captioned walkthrough](docs/videos/XSIAR-01-Set-up-keys.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-01-Set-up-keys.mp4) | [![Protect a file, captioned walkthrough](docs/videos/XSIAR-02-Protect-a-file.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-02-Protect-a-file.mp4) |
| [▶ MP4 · 31 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-01-Set-up-keys.mp4) · [Captions](docs/videos/XSIAR-01-Set-up-keys.srt) | [▶ MP4 · 38 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-02-Protect-a-file.mp4) · [Captions](docs/videos/XSIAR-02-Protect-a-file.srt) |

| **03 · Verify and open** | **04 · Migrate an export** |
| :--- | :--- |
| [![Verify and open, captioned walkthrough](docs/videos/XSIAR-03-Verify-and-open.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-03-Verify-and-open.mp4) | [![Migrate an export, captioned walkthrough](docs/videos/XSIAR-04-Migrate-an-export.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-04-Migrate-an-export.mp4) |
| [▶ MP4 · 41 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-03-Verify-and-open.mp4) · [Captions](docs/videos/XSIAR-03-Verify-and-open.srt) | [▶ MP4 · 33 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-04-Migrate-an-export.mp4) · [Captions](docs/videos/XSIAR-04-Migrate-an-export.srt) |

### Setup and devices

| **05 · Install and run your first test** | **06 · Generate a private passphrase** |
| :--- | :--- |
| [![Install and run your first test, captioned walkthrough](docs/videos/XSIAR-05-Install-and-run-your-first-test.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-05-Install-and-run-your-first-test.mp4) | [![Generate a private passphrase, captioned walkthrough](docs/videos/XSIAR-06-Generate-a-private-passphrase.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-06-Generate-a-private-passphrase.mp4) |
| [▶ MP4 · 37 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-05-Install-and-run-your-first-test.mp4) · [Captions](docs/videos/XSIAR-05-Install-and-run-your-first-test.srt) | [▶ MP4 · 36 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-06-Generate-a-private-passphrase.mp4) · [Captions](docs/videos/XSIAR-06-Generate-a-private-passphrase.srt) |

| **07 · Enroll and check passkeys** | **08 · USB, NFC and device checks** |
| :--- | :--- |
| [![Enroll and check passkeys, captioned walkthrough](docs/videos/XSIAR-07-Enroll-and-check-passkeys.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-07-Enroll-and-check-passkeys.mp4) | [![USB, NFC and device checks, captioned walkthrough](docs/videos/XSIAR-08-USB-NFC-and-device-checks.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-08-USB-NFC-and-device-checks.mp4) |
| [▶ MP4 · 46 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-07-Enroll-and-check-passkeys.mp4) · [Captions](docs/videos/XSIAR-07-Enroll-and-check-passkeys.srt) | [▶ MP4 · 39 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-08-USB-NFC-and-device-checks.mp4) · [Captions](docs/videos/XSIAR-08-USB-NFC-and-device-checks.srt) |

### Files and keys

| **09 · Hash, sign and verify files** | **10 · Create and share holder keys** |
| :--- | :--- |
| [![Hash, sign and verify files, captioned walkthrough](docs/videos/XSIAR-09-Hash-sign-and-verify-files.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-09-Hash-sign-and-verify-files.mp4) | [![Create and share holder keys, captioned walkthrough](docs/videos/XSIAR-10-Create-and-share-holder-keys.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-10-Create-and-share-holder-keys.mp4) |
| [▶ MP4 · 40 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-09-Hash-sign-and-verify-files.mp4) · [Captions](docs/videos/XSIAR-09-Hash-sign-and-verify-files.srt) | [▶ MP4 · 42 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-10-Create-and-share-holder-keys.mp4) · [Captions](docs/videos/XSIAR-10-Create-and-share-holder-keys.srt) |

| **11 · Protect and restore a test file** | **12 · Add context and a file password** |
| :--- | :--- |
| [![Protect and restore a test file, captioned walkthrough](docs/videos/XSIAR-11-Protect-and-restore-a-test-file.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-11-Protect-and-restore-a-test-file.mp4) | [![Add context and a file password, captioned walkthrough](docs/videos/XSIAR-12-Add-context-and-a-file-password.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-12-Add-context-and-a-file-password.mp4) |
| [▶ MP4 · 32 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-11-Protect-and-restore-a-test-file.mp4) · [Captions](docs/videos/XSIAR-11-Protect-and-restore-a-test-file.srt) | [▶ MP4 · 49 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-12-Add-context-and-a-file-password.mp4) · [Captions](docs/videos/XSIAR-12-Add-context-and-a-file-password.srt) |

| **13 · Rotate keys and retire old ones** | **14 · Store packets in a local vault** |
| :--- | :--- |
| [![Rotate keys and retire old ones, captioned walkthrough](docs/videos/XSIAR-13-Rotate-keys-and-retire-old-ones.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-13-Rotate-keys-and-retire-old-ones.mp4) | [![Store packets in a local vault, captioned walkthrough](docs/videos/XSIAR-14-Store-packets-in-a-local-vault.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-14-Store-packets-in-a-local-vault.mp4) |
| [▶ MP4 · 39 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-13-Rotate-keys-and-retire-old-ones.mp4) · [Captions](docs/videos/XSIAR-13-Rotate-keys-and-retire-old-ones.srt) | [▶ MP4 · 38 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-14-Store-packets-in-a-local-vault.mp4) · [Captions](docs/videos/XSIAR-14-Store-packets-in-a-local-vault.srt) |

### Migration and automation

| **15 · Collect separate contributions** | **16 · Migrate older encrypted files** |
| :--- | :--- |
| [![Collect separate contributions, captioned walkthrough](docs/videos/XSIAR-15-Collect-separate-contributions.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-15-Collect-separate-contributions.mp4) | [![Migrate older encrypted files, captioned walkthrough](docs/videos/XSIAR-16-Migrate-older-encrypted-files.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-16-Migrate-older-encrypted-files.mp4) |
| [▶ MP4 · 37 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-15-Collect-separate-contributions.mp4) · [Captions](docs/videos/XSIAR-15-Collect-separate-contributions.srt) | [▶ MP4 · 46 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-16-Migrate-older-encrypted-files.mp4) · [Captions](docs/videos/XSIAR-16-Migrate-older-encrypted-files.srt) |

| **17 · Protect an OpenSSH export** | **18 · Stream files and automate jobs** |
| :--- | :--- |
| [![Protect an OpenSSH export, captioned walkthrough](docs/videos/XSIAR-17-Protect-an-OpenSSH-export.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-17-Protect-an-OpenSSH-export.mp4) | [![Stream files and automate jobs, captioned walkthrough](docs/videos/XSIAR-18-Stream-files-and-automate-jobs.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-18-Stream-files-and-automate-jobs.mp4) |
| [▶ MP4 · 36 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-17-Protect-an-OpenSSH-export.mp4) · [Captions](docs/videos/XSIAR-17-Protect-an-OpenSSH-export.srt) | [▶ MP4 · 37 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-18-Stream-files-and-automate-jobs.mp4) · [Captions](docs/videos/XSIAR-18-Stream-files-and-automate-jobs.srt) |

### Developer tools

| **19 · Encrypt messages in Python** | **20 · Stream through the Python API** |
| :--- | :--- |
| [![Encrypt messages in Python, captioned walkthrough](docs/videos/XSIAR-19-Encrypt-messages-in-Python.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-19-Encrypt-messages-in-Python.mp4) | [![Stream through the Python API, captioned walkthrough](docs/videos/XSIAR-20-Stream-through-the-Python-API.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-20-Stream-through-the-Python-API.mp4) |
| [▶ MP4 · 49 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-19-Encrypt-messages-in-Python.mp4) · [Captions](docs/videos/XSIAR-19-Encrypt-messages-in-Python.srt) | [▶ MP4 · 33 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-20-Stream-through-the-Python-API.mp4) · [Captions](docs/videos/XSIAR-20-Stream-through-the-Python-API.srt) |

| **21 · Protect a database field with XCQE** | **22 · Use Node.js or standalone XCQE** |
| :--- | :--- |
| [![Protect a database field with XCQE, captioned walkthrough](docs/videos/XSIAR-21-Protect-a-database-field-with-XCQE.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-21-Protect-a-database-field-with-XCQE.mp4) | [![Use Node.js or standalone XCQE, captioned walkthrough](docs/videos/XSIAR-22-Use-Node-js-or-standalone-XCQE.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-22-Use-Node-js-or-standalone-XCQE.mp4) |
| [▶ MP4 · 48 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-21-Protect-a-database-field-with-XCQE.mp4) · [Captions](docs/videos/XSIAR-21-Protect-a-database-field-with-XCQE.srt) | [▶ MP4 · 44 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-22-Use-Node-js-or-standalone-XCQE.mp4) · [Captions](docs/videos/XSIAR-22-Use-Node-js-or-standalone-XCQE.srt) |

| **23 · Try the native Rust build** |
| :--- |
| [![Try the native Rust build, captioned walkthrough](docs/videos/XSIAR-23-Try-the-native-Rust-build.webp)](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-23-Try-the-native-Rust-build.mp4) |
| [▶ MP4 · 43 sec](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-23-Try-the-native-Rust-build.mp4) · [Captions](docs/videos/XSIAR-23-Try-the-native-Rust-build.srt) |

## 🧭 Choose your next step

![Select Protect for ordinary files, Migrate for exports, Verify to check the signature, or Open to read a packet.](docs/images/choose.svg)

**Moving an existing key?** **Migrate a copy** preserves and verifies exported SSH keys, RSA keys, certificates and token files byte for byte. Account access stays unchanged. See [supported formats](docs/MIGRATION.md).

### Choose a method for each holder

![Use a local passphrase, a browser passkey with PRF support or a compatible USB authenticator.](docs/images/unlock.svg)

Choose **Local passphrase** for device-free setup. Each holder can have a separate expiry. Expiry blocks new use by default. Older packets still need the original keys. See [passkeys](docs/PASSKEYS.md) and [rotation](docs/KEY_LIFECYCLE.md).

## 🔐 From original file to verified copy

![Sender selects public keys, encrypts and signs. Reader checks both signatures, unlocks every key and saves a verified copy.](docs/images/process.svg)

| File | What to do with it |
| --- | --- |
| `.xpk` | Give each public recipient bundle to the sender. |
| `.xsk` | Keep this encrypted key or passkey descriptor with its holder. |
| `.xsign` | Keep the signing key private. It cannot unlock the file. |
| `.xverify` | Give readers a verification key through a trusted channel. |
| `.xs3` | Send the encrypted packet. The original file stays readable. |

**Verify a file** can check the signer without private keys. To check the contents, choose **Compare decrypted bytes with original** and supply every holder’s key. For mixed groups, select **Choose separately for each key**.

## 🧮 How the keys work

![Three hybrid secrets feed one root derivation, then separate encryption and commitment keys.](docs/images/key-schedule.svg)

1. **One contribution per holder.** ML-KEM-1024 and ephemeral X25519 produce two secrets per holder. HKDF-SHA512 combines them with that holder’s public keys and exchange data into one contribution `Zᵢ`.
2. **All contributions together.** XSIAR sorts by recipient fingerprint. The diagram shows the inputs for three holders. The double bars mean joining byte strings in order. An optional extra passphrase contributes a separate Argon2id result.
3. **Two derived keys.** HKDF derives separate keys for payload encryption and the HMAC commitment. Before opening the file, XSIAR checks both signatures, then checks the commitment before decrypting. The packet stores no copy of the payload key.

<details>
<summary><strong>See the derivation and file processing steps</strong></summary>

`F(secret, salt, label)` derives 32 bytes using HKDF-SHA512 with a [prefixed label](docs/FORMAT.md#authenticated-bytes). Let `D` mean SHA-256, `P` the prefix of the packet and `H` the header through the ordered recipient entries. `W` is empty unless the passphrase factor is enabled.

```text
Zᵢ      = F(mlkem_secretᵢ || x25519_secretᵢ, D(P), "hybrid" || exchangesᵢ || public_keysᵢ)
root    = F(Z₁ || … || Zₙ || W, D(H), "root" || ordered_fingerprints)
payload = F(root, D(H), "payload")
commit  = F(root, D(H), "commit")
```

The default file cipher is ChaCha20-Poly1305. AES-256-GCM is selectable with matching bundles. XSIAR authenticates each 64 KiB streaming chunk and marks the final chunk. ML-DSA-65 and Ed25519 sign the packet transcript, including the context hash. Context binds a record to its tenant, table, row, field and version. Size buckets, fingerprints and recipient count remain visible.

[Full design](docs/DESIGN.md) · [Packet layout](docs/FORMAT.md) · [Threat model](docs/THREAT_MODEL.md)
</details>

## ⌨️ Try it in a terminal

After [installation](START-HERE.md), use an example file named `note.txt`. Enter different passphrases when prompted.

```sh
xsiar sign-keygen owner
xsiar keygen alice --expires 90d
xsiar keygen bob --expires 180d
xsiar seal note.txt note.xs3 --to alice --to bob
xsiar unseal note.xs3 copy.txt --key alice --key bob --trust owner
```

## 🧩 Integrate XCQE

Choose the [standalone Python library](docs/STANDALONE.md) or [API included with either edition](docs/XCQE.md). Both use the same packet format. Explore the [SQLite example](examples/xcqe_sqlite.py), [Node.js bridge](examples/xcqe_node.mjs) and [command cookbook](docs/COOKBOOK.md).

**Upgrading from 0.7.0?** Keep the original reader, keys and files. The access rules changed. Follow the [migration guide](docs/MIGRATION.md) and verify the new copy before retiring the old one.

[Documentation](docs/README.md) · [Validation](docs/VALIDATION.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Citation

**[Sivaa Arumugam Ramakrishnan](https://github.com/s-i-a-r-r)** · [XSIAR 0.8.1](https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.8.1) · [CITATION.cff](CITATION.cff)

> Ramakrishnan, S. A. (2026). *XSIAR* (Version 0.8.1) [Computer software]. GitHub. https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.8.1

<details>
<summary>Copy BibTeX</summary>

```bibtex
@software{ramakrishnan_xsiar_0_8_1,
  author  = {Ramakrishnan, Sivaa Arumugam},
  title   = {{XSIAR}},
  version = {0.8.1},
  year    = {2026},
  url     = {https://github.com/s-i-a-r-r/xsiar/releases/tag/v0.8.1}
}
```

</details>

Maintained by [s-i-a-r-r](https://github.com/s-i-a-r-r) · [Apache License 2.0](LICENSE)
