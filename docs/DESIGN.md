# Design and implementation plan

The Python reference defines interoperability. Validate its packet and key logic before CLI work. After conformance and parser testing, compare Rust with the reference in both directions. Hardware, protocol modelling, age integration and release packaging follow the differential gate. An experimental envelope must wait for those gates. The live 0.7 release is separate.

## What changes

The old xcqe.py generated a random root, stored three pairwise wraps, simulated a phase table and split bytes with XOR parity. XSIAR now uses one packet. It retains ML-KEM-1024, HKDF, ChaCha20-Poly1305 and external record context. It removes all alternate paths to a payload key. Historical formats belong only in a separate read-only migration tool. Never try another profile after decryption fails.

## Schedule

Use the [format](FORMAT.md) names. D(x) means SHA-256. F(x,s,i) is 32 bytes of HKDF-SHA-512 with input x, salt s and the fixed domain prefix B from [the packet format](FORMAT.md#authenticated-bytes) followed by i. Public keys are raw bytes.

1. Sort by suite-specific fingerprint and reject duplicates. For each recipient use a fresh ML-KEM-1024 encapsulation and ephemeral X25519 exchange. Validate the ML-KEM encoding and reject a zero shared secret. Bind both transcripts to avoid ambiguity across recipients.
2. For recipient i derive Z_i = F(ss_M || ss_X, D(P), "hybrid" || ct_M || ct_X || pk_M || pk_X).
3. W is empty unless the passphrase bit is set. In that case W is Argon2id v19 of NFC UTF-8 using P's parameters, producing 32 bytes. No alternate attempt is permitted.
4. R = F(Z_1 || ... || Z_N || W, D(H), "root" || fp_1 || ... || fp_N). Derive the payload and commitment keys as F(R, D(H), "payload") and F(R, D(H), "commit"). Store neither R nor the payload key.
5. K = HMAC-SHA256(commitment key, B || "commitment" || D(H) || payload key). Compare in constant time. This extra binding is a design goal requiring review.
6. Use a standard AEAD with the fresh 96-bit nonce. ChaCha20-Poly1305 is the default. AES-256-GCM is available for systems with efficient AES. Require both ML-DSA-65 and Ed25519 over the same statement before decapsulation. Public verification establishes attribution only against a trusted signer.
7. Wrong inputs give one failure. Dispatch never negotiates a weaker suite. The first profile reserves unsupported extensions and refuses them.

## M0 assumptions and open questions

The signed header includes the commitment and length in the signed transcript. H ends before K so deriving K has no circular dependency. Suite fingerprints differ across ciphers. Signed bundles must identify the intended suite. The 16 MiB limit counts padding. The last instruction retains both simulations as a possible future composition. The exact reference file and byte layout remain unresolved. No unreviewed cipher processes user data. The envelope and all custom compositions sit outside the security claim.
