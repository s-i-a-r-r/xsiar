# Change history

## 0.7.0 · Guided passkey enrollment

- Set separate protection for A, B and C in one desktop or terminal operation. Apply a common policy to all three without reusing credentials.
- Identify the holder and set in browser prompts, reject duplicate credential IDs and clean up staged files on cancellation.
- Check all holder pairs from the verification screen. Existing files, keys and XCQE profiles remain compatible.

## 0.6.0 · XCQE for applications

- Publish XSIAR Core Quantum Encryption as one reusable Python file shared by desktop recovery and application code.
- Bind database ciphertext to a trusted record context. Include a SQLite example, private-pipe adapter and Node.js integration.
- Add visible steps for file selection, keys, encryption and verification. Existing split and Armour formats remain readable.

## 0.5.0 · File protection and key migration

- Start with the XSIAR three-key construction in Files or Migration. Create all three key pairs together and verify two parts against the original.
- Stream large split files with authenticated framing. Keep reading earlier packets and expand the Armour size range.
- Protect arbitrary exported keys or tokens, verify one-file migrations and support RSA-OAEP-SHA256 import with a PEM or OpenSSH private key.
- Generate passphrases with configurable words, separators or character sets. Distinguish signing, encryption and recovery keys in the desktop app.
- Keep previous readers for old backups. New framed split files require 0.5.0 or later. Launchers remain unsigned.

## 0.4.0 · Desktop release

- Ship a desktop ZIP with the launchers, user guide, checksums and licenses. The Python packages remain available separately.
- Keep long forms accessible on smaller screens, clear stale results on retry and confirm when a copy matches the original.

- Suggest an unused .xsa name on the desktop and offer to compare the new copy with the original. Keep the context and file paths for verification. Ask again for credentials.
- Check file structure, credential type and output conflicts before prompting in Armour. Authentication and exclusive output creation still run separately.
- Detect additional changes to open files on POSIX systems using their change timestamps. The file formats remain unchanged.
- Add accessible names for file controls, a guide for new users and a command cookbook.

## 0.4.0rc2 · Desktop identity and release checks

- Show the same icon in Windows executables, the desktop sidebar, app window and documentation.
- Bind the passkey helper to loopback without waiting for reverse DNS.
- Return the expected HTTP error on Windows when rejecting a passkey request with unread data.
- Validate the packaged icon during desktop tests.
- Verify each native launcher against the release wheel before the package registry upload.

## 0.4.0rc1 · Desktop distribution

- Build launchers for Windows, macOS and Linux. Include the Python wheel, runtime pins and setup checks.
- Reject changing input files, invalid passkey output and attempts to rotate a record to the same private identity.
- Stage vault creation and backup before publishing an output. Extend relock to ML-DSA signing keys.
- Preserve the existing file formats and recovery vectors. See docs/AUDIT.md for the scope of validation.


## 0.4.0a1 · Armour and migration

- Add chunked files with X-Wing HPKE or Argon2id and a separate ML-DSA-87 signing identity.
- Add a local Qt application and shared CLI commands for verification, conversion, SQLite archives, utilities and offline challenge kits.
- Add the Scuttle v0 field adapter, explicit authentication policy and multi-generation reader.
- Add gradual SQLite conversion, authenticated import profiles, a trusted export path and independent upstream vector checks.
- Retain the older BOX, split file, SSH and protected key formats. The new binary hybrid public key is separate from an existing ML-KEM public PEM.

## 0.3.0a1 · Messages and OpenSSH

- Added one-envelope encryption for bytes, files and pipes, with ChaCha20-Poly1305 or AES-256-GCM. Use a shared secret, passphrase or single ML-KEM recipient.
- Added protected OpenSSH Ed25519 identities with passkeys, phrases, temporary local agent loading and an optional password-encrypted OpenSSH export.
- Added an SSH extra for encrypted key interchange, an OpenSSH interoperability check and dedicated message and key tests.
- Preserved both earlier split-file formats and the existing ML-KEM key format.

## 0.2.0a2 · Recovery and maintenance

- Added `repair` and `verify` to the CLI and library. Packet version 2 is unchanged.
- `relock` now requires an explicit `--protect` mode. Previously omitting it could remove passkey protection.
- Added archived v1/v2 public samples, recovery tests and distribution consistency checks.
- Added a monthly compatibility run, dependency advisory scan and a staged release with TestPyPI checksum checks.
- Aligned package metadata and project links with s-i-a-r-r/xsiar.

## 0.2.0a1 · Research alpha

- Standalone Python package, `xsiar` console entry point and importable bytes API.
- New private key protection with Argon2id, WebAuthn PRF or both. Added `relock` and public-key fingerprint inspection.
- Version 2 authenticates the phase table with each wrap before decoding it. Readers accept version 1 packets and original encrypted PEM private keys.
- Output creation uses restricted temporary files, no-overwrite linking and rollback on routine publication errors.
- Added cross-platform CI, opt-in publishing, examples, tests and format documentation.
- Earlier v0.1 tools cannot read new packets or new protected keys. Retain known-good originals.

## 0.1 · Initial experiment

Three ML-KEM recipients, any-pair root recovery, a simulated phase table, authenticated payload and three file parts with XOR parity.
