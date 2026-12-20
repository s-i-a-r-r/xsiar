# Threat model

A sender has authenticated recipient public keys. A reader pins the sender's verification key independently. The host, random generator, cryptographic backend, local time and supply of current signed revocations must be trustworthy. Public-key substitution before that trust step is outside the protocol.

The design aims to protect recorded traffic against future quantum computers, retain confidentiality if just one family of key exchange fails, and require all N private keys even if an adversary has N minus one. It aims to detect packet edits, truncation, reordering, splicing, recipient substitutions and suite changes. Knowing public keys alone should never authorize a signed packet. These are goals pending independent review. Explicit unsigned experiments lack attribution.

A compromised host, malicious library, endpoint malware and runtime side channels are excluded. The native file passphrase path clears its Argon2id working buffer on normal return or a returned error. This does not cover aborts, swap, copies made elsewhere or the Python runtime. Python cannot guarantee memory clearing. Secret buffers are short-lived where possible. The design cannot undo plaintext disclosure, ensure deletion, prevent replay or guarantee availability. Bind a trusted monotonically increasing version for replay-sensitive records.

Losing any required key or extra passphrase permanently loses access. There is no override. Packet size, padded bucket, number of recipients, suite, flags, signer and recipient fingerprints are visible. Interaction order and device prompts can disclose local information even when error messages are identical.

See the [symbolic checks](FORMAL.md) for modelled disclosures, assumptions and exclusions.

The proposed XCQE phase-table envelope is a classical simulation outside the security argument and any core protocol model. No security property relies on it.
