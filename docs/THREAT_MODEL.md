# Threat model

A sender has authenticated recipient public keys. A reader pins the sender's verification key independently. The host, random generator, cryptographic backend, local time and supply of current signed revocations must be trustworthy. Public-key substitution before that trust step is outside the protocol.

The design aims to protect recorded traffic against future quantum computers, retain confidentiality if just one family of key exchange fails, and require all N private keys even if an adversary has N minus one. It aims to detect packet edits, truncation, reordering, splicing, recipient substitutions and suite changes. Knowing public keys alone should never authorize a signed packet. These are goals pending independent review. Explicit unsigned experiments lack attribution.

A compromised host, malicious library, endpoint malware and runtime side channels are excluded. The native file passphrase path clears its Argon2id working buffer on normal return or a returned error. This does not cover aborts, swap, copies made elsewhere or the Python runtime. The design cannot undo plaintext disclosure, ensure deletion, prevent replay or guarantee availability. Bind a trusted monotonically increasing version for replay-sensitive records.

Losing any required key or extra passphrase permanently loses access. There is no override. Packet size, padded bucket, number of recipients, suite, flags, signer and recipient fingerprints are visible. Interaction order and device prompts can disclose local information even when error messages are identical.

See the [symbolic checks](FORMAL.md) for modelled disclosures, assumptions and exclusions.

The proposed XCQE phase-table envelope is a classical simulation outside the security argument and any core protocol model. No security property relies on it.

## Automatic secret cleanup

The main branch uses scoped, mutable storage for selected temporary secrets. Cleanup overwrites those buffers in place when the scope ends, including during normal exception handling. This reduces how long those values remain available. It does not change the file format, access policy or encryption strength.

| Operation | Buffers XSIAR overwrites |
| --- | --- |
| Software key storage | Working copies of private seeds, the UTF-8 password buffer and the derived keystore key |
| Passkey setup and unlock | The temporary 96-byte recipient seed |
| Python message, record and stream operations | Combined exchange inputs, hybrid contributions, optional passphrase factor, root material, commitment key and payload key |
| Python contribution workflow | Temporary wrapping keys and decrypted contribution buffers |

The Python implementation uses the pinned backend's `derive_into` and `decrypt_into` APIs to write directly into mutable buffers where supported. The standalone XCQE library uses the same Python protocol code. The Rust extension has its own cleanup paths. The two editions share Python key storage and passkey handling.

**Limits.** An operation still needs live keys and plaintext. The caller controls the lifetime of its own inputs, returned plaintext and private-key objects. Python strings, immutable bytes returned by key exchange or key export, authenticator responses and internal library copies can persist. Cleanup cannot reach clipboard history, swap, snapshots or crash dumps. A forced stop or power failure can interrupt cleanup. Legacy import routines are outside the scope of this feature. See the [backend's memory guidance](https://cryptography.io/en/latest/limitations/#secure-memory-wiping).

**Verification.** Run `xsiar memory-check` on a build containing this change. It fills a disposable buffer and examines the same allocation after cleanup. The [regression tests](../tests/test_memory.py) retain views during actual operations, including interrupted streams, incorrect passphrases and damaged contributions. Neither check can establish that every copy has disappeared from the process.
