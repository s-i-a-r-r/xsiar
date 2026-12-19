# XSIAR packet format

Draft 1. Unsigned integers use big-endian encoding. Byte strings have no terminators.
Concatenation follows table order. P is the prefix through the optional parameters.
H is P plus every recipient entry. L encodes the ciphertext length including tags.

```mermaid
flowchart LR
    P[Prefix] --> R[Sorted recipients] --> K[Commitment] --> C[Length and ciphertext] --> S[Length and signatures]
```

| Offset or order | Bytes | Value |
|---|---:|---|
| 0 | 8 | ASCII XSIAR03! |
| 8 | 1 | 3 |
| 9 | 2 | 1 for ChaCha20-Poly1305, 2 for AES-256-GCM, 3 reserved for P-256 with ChaCha20-Poly1305 |
| 11 | 1 | flags, bit 0 record, 1 stream, 2 signed, 3 passphrase, 4 padded. Bit 5 reserved for an experimental envelope. Reject other combinations and unimplemented flags. |
| 12 | 1 | N from 2 to 32 |
| 13 | 12 | random base nonce |
| 25 | 32 | SHA-256 of raw ML-DSA-65 public key followed by Ed25519 public key, all zeros only for explicitly unsigned packets |
| 57 if bit 3 | 23 | random salt[16], memory KiB[4], iterations[1], lanes[1], zero[1]. Bounds 65536..262144, 3..6, 4..8. |
| per holder | 32 + 1568 + 32 | SHA-256(suite u16, raw ML-KEM-1024 public key, raw X25519 public key), ML-KEM ciphertext, ephemeral X25519 public key. Suite 3 uses 65 final bytes for uncompressed P-256. |
| after H | 32 | key commitment K |
| after K | 8 | L |
| after L | L | AEAD ciphertext including 16-byte tag per chunk |
| trailer | 2 | 3373 if signed, 0 if explicitly unsigned |
| final | 3309 + 64 or 0 | ML-DSA-65 signature then Ed25519 signature |

Require strictly increasing fingerprints. Reject truncation, excess bytes, unknown versions and non-canonical lengths before allocation. No optional recipient. Inspect reports untrusted metadata. Verification requires independently trusted keys and the original context. Unsigned use requires explicit API opt-in on both ends and has no sender authentication. CLI packets always require signatures.

## Authenticated bytes

The fixed domain prefix B is ASCII `XSIAR/`, lowercase `v`, the packet format byte written as a decimal digit and a trailing slash. Its hex bytes are `58 53 49 41 52 2f 76 33 2f`. This prefix belongs to the file format and is independent of the software release number.

C is the caller's context or empty. Records require 1..65536 bytes and a separate entry point. Files also allow up to 65536 context bytes. Use an unambiguous encoding of tenant, table, row, field and version. Both signatures use B followed by ASCII `sig` followed by SHA-512(H || K || L || ciphertext || SHA-256(C)). The signatures use the empty ML-DSA context. AEAD associated data is H || C. K is independently recomputed before AEAD. All HKDF and commitment inputs appear in [Design](DESIGN.md).

Small messages contain one ciphertext with 0..16777216 plaintext bytes after padding. For padding, prefix the true byte count as u64, append data, then zero-fill to max(256, Padmé(count + 8)). For n = count + 8, let e be bit_length(n) minus one. Round n up to a multiple of 2^(e - bit_length(e)). Validate the exact bucket, count and all zero bytes.

Stream files use 65536 plaintext bytes per non-final chunk. The final chunk may be shorter. Empty input has one final chunk. Only the tail is padded. With padding, encode the last 0..65535 input bytes as a single padded tail. If its physical length exceeds 65536, split that encoding over two chunks. Flag this case with a fixed final chunk length of 8 by filling the encoding to 65544 instead. An ordinary padded final chunk has length at least 256. Each chunk appends its own tag. XOR the nonce with the zero-based u96 chunk counter. Append a one-byte final indicator (0 or 1) to the AAD. Verify the entire signed stream before processing any chunk. Never release an incomplete file.

## Small-file contributions

After signature verification each holder constructs B from ASCII XS-CTR03, SHA-256 of the entire packet, that holder's 32-byte fingerprint, the designated combiner's 32-byte fingerprint for the suite and a random 12-byte nonce. Run the same hybrid exchange to that combiner with prefix B, producing T (1600 bytes) and secret S. The blob is B || T || ChaCha20-Poly1305(F(S,D(B),"contribution"), nonce, Z_i, B || T). The final 48 bytes contain a single contribution and its tag. No payload key is wrapped. Verify the original packet and every contribution and require the exact set. The combiner sees all contributions. Protect them as sensitive data.
