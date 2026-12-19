# Validation evidence

The v3 development build is for disposable data. No independent audit, hardware certification, lifetime guarantee or claim of universal compatibility has been made.

| Area | Evidence and limitations |
| --- | --- |
| Application | The integration run passed 71 local tests. Desktop automation used a headless Qt session to create a software group, seal, verify, open, migrate, generate a password and hash a file. |
| Compatibility | The Node child process and SQLite BLOB examples completed a signed round trip. Both frozen packet vectors and 50 bidirectional Python and Rust cases passed. |
| Legacy | Disposable password Armour, X-Wing Armour and password XSB samples created by the 0.7 implementation returned identical bytes after conversion. Coverage of old formats is selective. |
| Large files | The earlier [large file measurement](STAGES.md) covered just over 1 GiB. No 1 TiB result is claimed. The protocol limit is 2³² chunks including any encoded tail. Filesystem and available storage impose other limits. |
| Passkeys | Chromium virtual credentials exercised enrollment, repeat derivation and rejection. Three virtual authenticators opened a packet in reverse order. Physical authenticator and device-level checks remain open. |
| Dependency review | [The register](../supply-chain/README.md) records 115 unresolved packages. A matching archive hash does not establish review coverage. |
| Packaging | A headless Linux application smoke test passed. A wheel built twice on one host matched after normalization. Different build hosts produced different digests. Signing and reproducibility are separate release checks. |

[Live checks](https://github.com/s-i-a-r-r/xsiar/actions) · [Test fixtures](../tests/vectors/README.md) · [Review notes](SELF_REVIEW.md) · [Disclosure](../SECURITY.md)
