# Armour • file format and assurance argument

For three-key XSIAR protection see [the split format](FORMAT.md). Armour is the separate single-file option and does not use a phase table.

## Goal

Preserve the exact byte sequence of a regular file inside an authenticated outer container. Giving an application the public hybrid key lets it create new containers without reading earlier ones. For local experiments a passphrase is also available. Keep inner passwords independent of all outer credentials.

```bash
xsiar hybrid-keygen owner --protect both
xsiar hash owner.xhpub
xsiar armour existing.enc layered.xsa --to owner.xhpub --context archive-42
xsiar check layered.xsa --identity owner.xhkey --original existing.enc --context archive-42
xsiar unarmour layered.xsa restored.enc --identity owner.xhkey --context archive-42
```

Only the reader needs the private file. Compare the public fingerprint with a trusted value before encrypting. A lost private key or context can cause permanent loss. For a local phrase-only file, omit both `--to` and `--identity`. Select `--cipher aes256` on creation to use AES-256-GCM. The default payload cipher is ChaCha20-Poly1305. Both use a 16-byte authentication tag.

## File layout

Integers use unsigned big-endian representation. All values below are in bytes.

| Offset | Length | Meaning |
| --- | --- | --- |
| 0 | 8 | XS-ARM01 |
| 8 | 1 | 1 for a phrase or 2 for X-Wing |
| 9 | 1 | 1 for ChaCha20-Poly1305 or 2 for AES-256-GCM |
| 10 | 8 | Original length L, at most 2^64 − 1. Older readers enforce a 1 TiB limit |
| 18 | 32 | Fresh random salt S |
| 50 | 0 or 1,168 | Hybrid key wrap only |
| 50 or 1,218 | variable | Authenticated chunks in order |

The fixed 50 bytes form B. In hybrid mode draw a random 32-byte root R and encrypt it using HPKE in base mode with X-Wing, HKDF-SHA256, AES-256-GCM and information B. The recipient public key consists of 1,184 ML-KEM bytes and 32 X25519 bytes. The wrapped root W consists of the 1,120-byte encapsulation and 48 encrypted bytes. The standard library backend handles the hybrid combiner. See [capture seed expansion](CAPTURE.md). Use an independent seed for every application.

In phrase mode W is empty. Derive R from the UTF-8 passphrase and S using Argon2id with 65,536 KiB of memory, three iterations, four lanes and 32 output bytes. A long independent phrase matters more than the presence of the word quantum in a product name. Offline guessing remains possible.

Let H be B concatenated with W. Let C be the external context of up to 65,536 bytes. The context is excluded from the file and must be reproduced exactly. Split plaintext into blocks of 1,048,576 bytes. The final block may be shorter. Always authenticate at least one block, even at zero length.

$$
n=\max(1,\lceil L/2^{20}\rceil),\qquad |F|=|H|+L+16n
$$

For each zero-based block i, let I be its eight-byte encoding. Let P be the literal ASCII string XS-ARM01/chunk. The following expressions specify the writer.

$$
D=\mathrm{SHA256}(H\Vert C),\quad A_i=P\Vert D\Vert I
$$

$$
K_i=\mathrm{HKDF}_{\mathrm{SHA256}}(\mathrm{ikm}=R,\mathrm{salt}=S,\mathrm{info}=A_i,L=32)
$$

$$
N_i=S[0:4]\Vert I,\quad T_i=\mathrm{AEAD.Seal}(K_i,N_i,M_i,A_i)
$$

Append T in order, including each tag. Changing the file header, context or index changes the expected authentication inputs. Truncation and appended bytes change the expected length. A fresh salt separates repeated encryptions. The safety argument assumes correct primitives, a working random generator, trusted keys and an uncompromised endpoint. Tests of these invariants provide implementation evidence. There is no independent proof of this container.

## Origin and substitution

HPKE base mode permits any person holding the public key to write a fresh valid packet. Verify a separate detached signature against an independently authenticated public key **before opening** an external packet. Work on an immutable copy so that the path cannot change between steps.

```bash
xsiar sign-keygen author --protect both
xsiar sign layered.xsa author.xskey layered.sig
xsiar hash author.xspub
xsiar verify-signature layered.xsa author.xspub layered.sig
```

A signature covers the exact statement XS-SIG01 followed by the eight-byte file length and SHA-512 digest. XSIAR signs that statement with ML-DSA-87 under context XSIAR/file-statement/SHA512/v1. This is an application-specific signed statement, distinct from HashML-DSA. The signature has 4,627 bytes and the public key has 2,592. The filename and external context are outside the signature. Verify the expected context and version separately. An authentic older version can still be replayed.

## Operational boundaries

- The hybrid and signing keys reuse the private-key envelope with separate XS-HYK01 and XS-SIG01 domains and a 32-byte seed. Their roles are separate from SSH and old split keys.
- Verification without output authenticates every chunk and optionally compares SHA-256 against an original in memory. Restore uses a private same-directory temporary file and creates the final hard link only after complete authentication. An interrupted operation may leave partial plaintext in temporary storage.
- Close writers before taking a snapshot. Source size and modification time checks help catch routine concurrent edits. They cannot defend a hostile filesystem. Allow space for the new copy. Use a private directory on an encrypted volume.
- Encryption protects bytes only. It does not remove copies, hide size, update permissions, prevent deletion or restore missing keys. It cannot secure an already compromised device.
- HPKE hybrid specifications and library encodings can evolve. Retain a tested reader, verify archived examples before upgrades, and preserve original data.

[HPKE library](https://cryptography.io/en/latest/hazmat/primitives/hpke/) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) · [HKDF](https://www.rfc-editor.org/rfc/rfc5869)
