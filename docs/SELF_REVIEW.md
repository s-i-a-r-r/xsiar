# Internal functional review

M1 checked the required operation order with instrumented tests. Untrusted signatures and wrong contexts stop before decapsulation. Incorrect commitment stops before payload AEAD. Noncanonical lengths, wrong profiles, missing, duplicate or unrelated keys, modified authentication bytes and wrong contributions return the same error. The recipient order on input is immaterial. An extra byte and truncation fail. This is functional evidence only.

The suite is in P, H, fingerprints and both signatures. Padding validation follows successful AEAD. The stream reader checks the signed snapshot before decrypting. Release output must be staged until completion. The explicit unsigned API lacks origin guarantees. It is excluded from CLI and record use.

Outstanding work includes external cryptographic review, timing analysis, side channels, hardware behavior and a second implementation comparison. Python does not guarantee constant time or erasure. No independent assurance is implied.

## Rust integration checks

Compared complete small packets from Python and Rust in both directions with 2, 3, 5, 8 and 32 recipients. Both committed fixture packets opened in Rust. Randomized comparisons covered both ciphers, context-bound records, unpadded messages, an explicit unsigned profile and additional passphrases. The native packet reader checked canonical length and order. The Rust signature routine checked both algorithms before any KEM work. The wrong-key subset, edited count, modified final byte and missing final byte returned failures. The reference tests separately exercise the commitment boundary before AEAD.

Rust uses zeroizing seed handles, constant-time comparison of commitments and a strict Ed25519 verifier. PyO3 releases the GIL for the main operations. Python key objects, temporary byte strings, caller buffers, interpreter state and OS paging remain outside the erasure guarantee. No claim of constant time across the protocol. The RustCrypto ML-DSA crate's own README reports no independent audit. This is a release consideration. No proof or review of a component establishes security of the composed protocol.
