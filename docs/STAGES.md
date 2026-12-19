# Implementation ledger

## M0
Checked 57-byte prefix, 23-byte KDF extension, 1632-byte entries and 3373-byte signature against the backend. H excludes the commitment. Signature includes length and commitment. See DESIGN.md for open envelope questions.

## M1
27 reference tests passed. Strict typing and lint passed. Cryptography 51.0.1 provides both standardized algorithms and seed import. It does not expose caller-chosen ML-KEM encapsulation coins or ML-DSA signing randomness. Fixtures replay fixed exchanges and signatures and independently verify and decrypt both packets. They do not test deterministic backend signing. Contributions cover signed small files. A designated combiner must be trusted to see the contributed secrets. The reserved passphrase field is activated in M2. Stream size is bounded by 2^32 chunks.

## M2
32 tests passed with typed Python modules. Chromium 161 virtual CTAP2.1 tested enrollment, re-derivation, cancellation and missing PRF. Direct FIDO client tests use a simulated response. Physical tests remain open. A single trusted owner signs a revocation snapshot. Its freshness is a local responsibility. Expiry uses UTC seconds. No online service is contacted.

## M3
37 tests passed including CLI round trips, atomic no-clobber output, acknowledgement, generic private-key errors, passphrase streams, rotation, rekey and revocation, simulated device keys and historical imports. The CLI assumes owner.xsign by default. Batch processes use protected files. Named output publication uses a no-replace hard link after fsync in a private directory. Filesystems without hard links fail closed. Exit 0 indicates success, 1 an operational failure and 2 invalid syntax. Batch rekey retains the original extra factor. No old format is inferred.

## M4
62 tests passed on Linux Python 3.11, 3.12 and 3.13. Python 3.12 branch coverage was 99% across the designated core modules and 96% across the package including the virtual Chromium check. Tests include 2, 3, 5 and 8 holders, all proper subsets, small and large sizes, all 56,064 single-bit changes to one signed packet, backend samples and bounded Hypothesis parser runs. The 16 MiB case uses unpadded mode. Larger padded files stream. See tests/vectors/README.md for sample selection and limitations. Runtime pins use the existing 51.0.1 backend. Development dependencies are locked to the tested environment with a Windows-only colorama pin. CI scheduling becomes active only on the default branch. Hardware, independent review and production release approval remain open.

The first hosted matrix passed Linux and macOS. All three Windows runs timed out connecting the synthetic HTTP client to localhost. Target the actual IPv4 listener directly in this test and send the expected localhost Host header. The browser origin and application policy are unchanged.

## M5a
The locked Rust 1.100.1 workspace uses libcrux-ml-kem 0.0.13, RustCrypto ML-DSA 0.1.3, dalek 3.0.0 and PyO3 0.30.1. Maturin 1.16.0 replaces setuptools to ship the extension. No change to the Python crypto backend. Both fixture packets and 50 randomized bidirectional scenarios passed before making native small messages and records the default. 63 tests then passed against the installed Linux wheel. Coverage was 99% on the selected Python core and wrapper modules. This number excludes Rust. Cargo tests, format and warning-denying Clippy passed. The native CLI currently inspects and verifies small signed packets. Streaming and remote contributions still use Python. The signed bundle parser has a Rust fuzz target. Audit tooling and hardware integration are separate gates.

## M5b
The installed wheel passed 66 tests, both frozen packets and 50 randomized differential cases. Python coverage was 97% on the designated core and wrappers. Streaming and distributed contributions now use Rust, with Python handling stream I/O, transcript hashing and orchestration. Both implementations can consume the other's streams and contributions. Private seed copies in Python remain a limitation. The two seeded Rust parser fuzz runs completed locally. CI uses a dated nightly and separate one-hour nightly budgets. Chromium virtual enrollment passed again.

Cargo deny passed. Cargo audit reported an unmaintained transitive macro dependency, RUSTSEC-2026-0173, under the all-targets graph. The host build did not select that dependency. Cargo vet fails with 133 unvetted external packages. The store intentionally contains no automatic exemptions. A direct exact-version safe-to-deploy search across Google, Mozilla, Bytecode Alliance and ISRG public records found four unique matches. This excludes review chains and does not establish trust. Reviewers must validate sources, criteria, deltas and outstanding packages before promotion. No release is authorized by a passing test matrix alone. Pinned dependency constraints for local crates now agree with the workspace version for cargo deny.

## M5c
The native public verifier now handles both packet layouts and external context. The installed Linux wheel sealed and opened 1,073,807,359 random bytes with three holders in reverse key order. The original and decrypted SHA-256 matched. The native CLI verified the same 1,074,077,912-byte packet and rejected a different context. The Python process peaked at 27,432 KiB resident memory, excluding the native verifier subprocess. This is a single local measurement. It does not establish a 1 TiB result. CI repeats a smaller 32 MiB case. The format permits at most 2^32 chunks of 64 KiB, including the encoded tail. Disk space and filesystem limits can intervene earlier. The 66 tests, 50 differential scenarios, both frozen packets, strict Clippy and the Rust workspace tests passed again. The CLI uses the same pinned SHA-2 library as the core. The dependency review gate remains open.

Reproduce the large-file check after installing the built wheel in a clean virtual environment. Run `cargo build --release --locked -p xsiar-cli` then `python tools/large_file.py 1024 target/release/xsiar-cli`. Allow at least 5 GiB of temporary storage. This test generates new disposable keys and removes all temporary files on normal exit.

## M5d
The first hosted run of M5c passed all nine Python and operating system jobs, Rust fuzzing and the dependency advisory and license check. The schedule and release-vetting jobs did not run on this push. A local Cargo Vet rerun still found 133 unvetted packages. The search of the other five registered review sources found no further direct matches. At least 35 dependency names have no matching record across the nine sources checked. No external trust grants were made.

The wheel build uses cibuildwheel 4.4.0 with a separate hash-locked Python 3.12 environment. Each target builds a CPython 3.11 stable ABI package. Linux containers use digest-checked rustup 1.29.4 and the existing Rust version. Five build identifiers resolved locally. The workflow tests each installed wheel against the Python reference and prints its digest. It has no publication credentials.

The first manylinux build requested formatter and linter components a second time during metadata generation. Rustup reported a conflict in cargo-fmt. Use the already installed, exact minimal release toolchain for wheel creation inside the containers. Formatting and Clippy remain mandatory in the separate check job.

The Intel macOS linker recorded 10.12 while the original packaging target requested 10.9. Declare 10.12 for the Intel wheel to match the built library. Apple silicon keeps its native baseline. A deployment tag is not evidence of a full OS compatibility test.

## M5e
Created the [dependency register](../supply-chain/README.md) using the exact workspace lock and installed archives. All 133 checksums matched. Verified 66 published review records against five hashed upstream snapshots. Cargo Vet recognizes 18 packages after working through the review chains. The remaining 115 still block the release check. No project review has been fabricated or waived. Correctly rejected an incomplete release check locally. Digest checks and differential tests cannot establish cryptographic safety. The review must include the hybrid combiner, all-recipient schedule, wire format, signature composition, commitment, padding and signed bundles.

## M5 integration follow-up
All five hosted stable ABI wheel jobs passed after the Linux and Intel macOS fixes. Added the three-credential CLI setup and mixed unlock selection to the installed application. Restored the local generator using the original 290-word list, explicit bounds and terminal-only output. The new tests exercise separate expiry policies, repeat enrollment refusal, mixed native unsealing and generator limits. Software keys use separate prompts. The browser and FIDO clients are simulated in the group test. The real Chromium virtual authenticator ran separately. No physical authenticator was available. The installed native wheel passed 69 tests, 50 differential scenarios and both fixture packets. Selected Python module coverage was 97%. The release review count is unchanged.

## Linux wheel reproducibility check
Two independent offline release-profile builds of 172f17e78761faca43280746ab5fbb3ad32d5e02 with SOURCE_DATE_EPOCH set to the commit timestamp produced identical native binaries. The original wheels differed in two entries. The CycloneDX inventory embedded the absolute checkout path for the two local packages, and RECORD reflected the different hashes. The new pre-signing check verifies the original RECORD entries, substitutes stable local crate references in the inventory, updates the inventory digest and size, and writes separate unsigned wheels. It rejects altered inputs and wheel signature sidecars. Never use it on a signed release.

After this step the complete Linux wheels matched byte for byte. The local digest was 4b3fc5d78151d7939c317821781ce49054232ce7bbc80a9e315c9e2fbc13ba6b. Reinstallation passed 69 tests and the differential suite. This is a local result on one build host for one revision. The hosted rebuild workflow checks a fresh pair using the same procedure. It does not verify the separately repaired cibuildwheel outputs, Windows, macOS or future releases. See .github/workflows/rebuild.yml for the commands.

## Main integration
The previous main tree is an ancestor of the v3 work. The integration adds a Qt desktop, PyInstaller evaluation packaging, PyPI-facing metadata, private verified migration, public integration adapter, bridge, command examples and release checks. Full local test count reached 71. Physical devices, independent cryptographic assurance, unresolved Cargo Vet entries and cross-host reproducibility remain open. Review the [validation record](VALIDATION.md).

The 0.7 application remains separate for historical workflows that cannot be reconciled with mandatory all-recipient access. Production credentials, native signing identities and release authorization are not bundled in this repository.
