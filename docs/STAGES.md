# Implementation ledger

## M0
Checked 57-byte prefix, 23-byte KDF extension, 1632-byte entries and 3373-byte signature against the backend. H excludes the commitment. Signature includes length and commitment. See DESIGN.md for open envelope questions.

## M1
27 reference tests passed. Strict typing and lint passed. Cryptography 51.0.1 provides both standardized algorithms and seed import. It does not expose caller-chosen ML-KEM encapsulation coins or ML-DSA signing randomness. Fixtures replay fixed exchanges and signatures and independently verify and decrypt both packets. They do not test deterministic backend signing. Contributions cover signed small files. A designated combiner must be trusted to see the contributed secrets. The reserved passphrase field is activated in M2. Stream size is bounded by 2^32 chunks.
