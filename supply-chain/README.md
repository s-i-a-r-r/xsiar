# XSIAR dependency review register

This register tracks the locked Rust workspace for main. The current review is incomplete. All 131 external crate archives matched their Cargo.lock SHA-256 digests. Cargo Vet accepted evidence for 18 packages. 113 require further review, including 14 of 15 direct dependencies. The 113 are evidence gaps, not findings of vulnerable code.

[review.csv](review.csv) records each crate, version, direct or transitive relationship, declared build scripts or procedural macros, missing criteria and checksum. It includes all target platforms. A build script entry indicates capability. It does not mean that the script ran on a particular host. The fuzz workspace has a separate lock and is outside this register.

## Release targets

Run `python tools/target_review.py` after fetching the lock. It checks normal and build dependencies of the Python extension on the two Linux targets, both Macs and Windows x64. It rejects proc-macro-error2, unused PKCS#8 support and the unused password string encoders. It also requires the primary algorithm, randomness and memory clearing dependencies. Cargo Vet continues to check the entire workspace lock, including conditional packages. A clean target check never waives an outstanding review.

## Reproduce the result

Use the repository toolchain, Python 3.11 or newer and a fresh Cargo cache. Do not run project checks on an untrusted host with signing credentials.

```sh
cargo install cargo-vet --version '=0.10.5' --locked
cargo fetch --locked
python tools/review_register.py
python tools/review_register.py --release
cargo vet --locked --frozen
```

The default command checks register freshness and archive integrity. The release command also requires full evidence. The final two commands currently fail. Do not treat successful compilation, tests, a matching archive checksum or an advisory scan as a substitute for review.

## Sources and limits

[imports.lock](imports.lock) contains 66 full or incremental review records from Bytecode Alliance, Google, ISRG, Mozilla and Zcash. These are third-party statements. A record can apply to an earlier release and form part of a chain of changes. Only explicit safe-to-deploy or safe-to-run criteria were imported, with no extrapolation to newer versions. No wildcard trust, blanket publisher trust or project exemptions were added. The project did not issue new signed reviews.

[sources.toml](sources.toml) records the source locations and SHA-256 digests of the input snapshots. To check a copy of those snapshots, save each file as its section name plus .toml in one directory and run `python tools/check_reviews.py DIRECTORY`. The check requires exact source hashes and compares reviewer, version or change range, criteria and notes. The original upstream URLs point to moving branches. A later snapshot needs review before updating these hashes. Normal CI uses the committed lock offline.

## Closing a gap

1. Start with direct cryptography and binding dependencies, then build scripts, procedural macros and the remaining graph. Review the exact version, enabled features, source origin, build behavior and relevant platform differences. Include the unmaintained proc-macro-error2 advisory in the disposition even though review records exist for that version.
2. Only accept evidence whose criteria and version range cover the actual locked dependency. A qualified reviewer must record the work under their own identity. Link supporting reports and describe any limitations. An independent protocol review remains separate.
3. Review the evidence diff, regenerate the register with `python tools/review_register.py --write` and rerun both release checks. A checksum change or a new dependency requires a fresh evaluation. Do not enable release automation until all release checks and the remaining product milestones pass.
