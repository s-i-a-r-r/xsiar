# Validation evidence

Use disposable data while the release review is open. No independent audit, hardware certification, lifetime guarantee or claim of universal compatibility has been made.

| Area | Evidence and limitations |
| --- | --- |
| Application | The [previous internal review](https://github.com/s-i-a-r-r/xsiar/actions/runs/50552402469) included 79 local tests. Use the linked live checks for the current revision. Desktop automation used a headless Qt session to create a software group, seal, verify, open, migrate, generate a password and hash a file. |
| Compatibility | The Node child process and SQLite BLOB examples completed a signed round trip. Both frozen packet vectors and 50 bidirectional Python and Rust cases passed. |
| Legacy | Disposable password Armour, X-Wing Armour and password XSB samples created by the 0.7 implementation returned identical bytes after conversion. Coverage of old formats is selective. |
| Large files | The earlier [large file measurement](STAGES.md) covered just over 1 GiB. No 1 TiB result is claimed. The protocol limit is 2³² chunks including any encoded tail. Filesystem and available storage impose other limits. |
| Passkeys | Chromium virtual credentials exercised enrollment, repeat derivation and rejection. Three virtual authenticators opened a packet in reverse order. Physical authenticator and device-level checks remain open. |
| Dependency review | [The register](../supply-chain/README.md) records 113 unresolved packages. A matching archive hash does not establish review coverage. |
| Packaging | A headless Linux application smoke test passed. A wheel built twice on one host matched after normalization. Different build hosts produced different digests. Signing and reproducibility are separate release checks. |

[Live checks](https://github.com/s-i-a-r-r/xsiar/actions) · [Test fixtures](../tests/vectors/README.md) · [Review notes](SELF_REVIEW.md) · [Disclosure](../SECURITY.md)

## Standalone XCQE and desktop checks

The separate Python library passed both signed fixtures and exchanged records and multichunk streams in both directions with native XSIAR using both ciphers. It shares the application code and relies on cryptography. It does not change the native dependency register. A local 0.8.0 stream check sealed and reopened 1,610,678,271 disposable bytes with three keys in reverse order and verified the SHA-256 digest. An additional sparse-file check encrypted 4,295,032,827 bytes with AES-256-GCM, verified both signatures with the Rust CLI and compared the decrypted stream length and SHA-256 digest with the source. This used a digest sink in place of writing a restored file. Three virtual WebAuthn devices also opened one packet in reverse order. Simulations do not establish physical support. See [how to verify build provenance](RELEASE.md#signed-build-provenance).

## Internal release review, 20 December 2026

The dependency register continues to block production. The Rust advisory scan also reported [RUSTSEC-2026-0173](https://rustsec.org/advisories/RUSTSEC-2026-0173) for the unmaintained proc-macro-error2 2.0.1. The all-target dependency tree reaches it through hax-lib-macros. The [target check](../tools/target_review.py) found it absent from all five default Python wheel build graphs. These Cargo graphs describe selected dependencies and do not establish binary contents. Track the upstream dependency and repeat the review on each supported target. This is a maintenance warning. It does not establish a vulnerability in XSIAR.

The release workflow now verifies the contents of distributions and compares checksums in the publisher job. The desktop lock is included in dependency scanning. See the [distribution checks](RELEASE.md#distribution-checks) and the live workflow results before relying on a particular build.
