# Changelog

## 0.8.2

- Package the same desktop icon on Windows and macOS without Pillow. The desktop packaging tool was the only consumer of this dependency.
- Add a citation to the Python package description. Keys, signatures and the encrypted file format remain compatible with 0.8.1.

## 0.8.1

- Automatically overwrite selected temporary secret buffers in the Python protocol, standalone XCQE, key storage and passkey derivation. Keys, file formats and encryption algorithms stay compatible.
- Check cleanup using `xsiar memory-check` or the desktop self-test. The check covers one disposable buffer. [Limits and tests](docs/THREAT_MODEL.md#automatic-secret-cleanup).
- Clear generated passphrases from the desktop field after 60 seconds, on navigation, when settings change and on window close. Clipboard copies remain outside the app.

## 0.8.0

XSIAR now uses the same product name in the desktop, documentation and build downloads. The package version follows the 0.7 release line. The packet format, encryption labels and key files are unchanged by this naming update.

Breaking change. All 2 to 32 named recipients must participate. Signed packets use hybrid recipient keys, hybrid signatures, a commitment and optional size padding. The CLI supports signed recipient lifetimes, rotation, revocation snapshots, optional passphrase factors and passkey-derived identities. See [migration](docs/MIGRATION.md). Earlier release history remains under the [0.7.0 tag](https://github.com/s-i-a-r-r/xsiar/blob/v0.7.0/CHANGELOG.md).

### Python distribution

- Package XSIAR for Python 3.11 and later with cryptography 51.0.1, the CLI, XCQE API and optional GUI. Build the Python wheel from its own source distribution with no XSIAR Rust extension. Keep the native release gated separately.
- Check both implementations with the same keys, records, passwords, streams and contributions. Preserve the original 0.7 installation during migration.

### Native memory and package checks

- Clear the Rust Argon2id working buffer when the file passphrase operation returns. Preserve the existing parameters, wire format and operating system randomness. Disable unused default features on the pinned Argon2, ML-DSA and AEAD crates. This removes password-hash and phc from both locks without upgrading dependencies.
- Check the five target dependency graphs in addition to full workspace vetting. Reject unexpected installer dependencies and inconsistent checksum manifests. Fix the publisher working directory and compare index records with the reviewed files after publication.

### Protocol checks

- Include [runnable ProVerif models](docs/FORMAL.md) in the source release. Check signed packets, the key schedule and commitment on pushes and require the full matrix for publication. No wire changes.

### License and package checks

- Validate the complete Apache-2.0 license in the repository and application packages. Ship the license with the desktop app and check it during packaging. Remove the unused BSD-2-Clause allowance from the Rust license policy.
- Check the five platform wheels and source package together on main, and include the source archive in signed provenance. These checks are separate from authorization to publish.

### Visual guide

The [README](README.md) now includes captioned desktop walkthroughs, decision maps and diagrams for file processing and key derivation. [Transcripts](docs/videos/README.md) cover all four tasks.

### Desktop and passkeys

- Start with three local passphrases and configure 2 to 32 independent holders. Set mixed unlock methods after restarting. Add keys from different folders.
- Run a disposable self-test without hardware. Check an existing passkey and cancel browser verification. Verify signatures before the desktop asks for the optional file passphrase.
- Show only relevant tools, verification fields and migration options. Configure character groups and clear a generated value when its settings change.

### Applications and provenance

- Build the separate [XCQE library](docs/STANDALONE.md) from the shared Python sources. Test record and stream compatibility in both directions against the native implementation.
- Add a local [USB and NFC acceptance test](docs/PASSKEYS.md#physical-acceptance-procedure) and simulated rejection tests.
- Pin actions/attest 4.2.2 to sign main build provenance without long-lived credentials. Verify the signed outputs against the originating commit. Platform signatures remain separate.

### Desktop, migration and integrations

The desktop now uses the same operations as the CLI. Added a signed-record XCQE writer and reader, local bridge, SQL and Node examples, signed packet vault, comparison, digest, detached signatures and selected historical importers. Replaced the network bootstrap launcher with packaged per-platform evaluation builds. The gui and ssh extras pin the tested Qt and bcrypt packages. Desktop builds pin PyInstaller and its supporting packages in desktop.lock. The [migration guide](docs/MIGRATION.md) lists changed commands and limits.

The release review is open. The previous 0.7.0 downloads remain available.
