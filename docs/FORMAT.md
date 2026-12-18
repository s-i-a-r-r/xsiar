# XSIAR packet format

Release 0.2.0a2 preserves the original version 2 writer format from 0.2.0a1. This is an implementation description for interoperability experiments. For files up to 16 MiB the command-line tool writes version 2 packets. Larger files use the framed extension below. It accepts the original version 1 packets and encrypted PKCS#8 keys for recovery. Earlier readers cannot open version 2.

## Pair access

Let the three ML-KEM-1024 encapsulations produce 32-byte secrets zᵢ and 1568-byte ciphertexts cᵢ. H contains the version magic, nonce and ordered recipient records. Use the first eight bytes of H as the domain prefix. Define D(k, label, n) as HKDF-SHA-512 on k, with salt SHA-256(H), info equal to the prefix concatenated with the label, and n output bytes (32 by default).

Generate a fresh uniform 32-byte root R and independent 12-byte nonce N. For each pair of indices (0,1), (0,2), (1,2), derive the wrap key

$$
K_{ij}=D(z_i \\Vert z_j,\\text{wrap}\\Vert i\\Vert j,32).
$$

Indices occupy one byte each. Seal R with ChaCha20-Poly1305 under this key, nonce N and associated data H ‖ i ‖ j ‖ Q. Version 1 omits Q from the wrap’s associated data. In version 2 each pair authenticates the phase table before its interpretation. Use a distinct key for every wrap and the payload. Never reuse the same key and nonce for another encryption.

## Simulated phase data

S consists of 112 independent base-five digits. Obtain 512 bytes from D(R, "phase", 512), discard 255 values and reduce remaining bytes modulo 5. Group the first 448 residues in fours (a,b,c,d). Abort on shortage. For each digit s, with ω = exp(2πi/5), y = x+a and t = y+c, compute in the field modulo 5

$$
|Q_s\\rangle=\\frac{1}{5}\\sum_{x,r=0}^4
\\omega^{sx+ax^3+bx+dy+tr^2}|r,r+t,r+2t\\rangle .
$$

Store the exponent as a single byte at index 25n + 5t + r for digit number n, starting at zero. For classical recovery, use x = 1, r = 0 and subtract the mask terms to recover s. After authenticating the file, re-encode all exponents and compare. The phase table has no independent secrecy claim.

In the ideal quantum model, coherent recovery from carriers i and j with labels u and v uses t = (v−u)/(j−i), r = u−it, y = t−c, x = y−a in the same field. Undo the mask phase and put r+kt into the spare register for missing index k. The simulator verifies decoupling from the lost system for all basis states. This is a mathematical model, separate from file parity.

## Binary layout

All concatenations use fixed field lengths unless specified. Text constants are ASCII. Integers are unsigned big-endian.

| Field | Bytes | Encoding |
| --- | ---: | --- |
| H | 4,820 | `XSIAR02!` or `XSIAR01!`, N, then three records of SHA-256(raw public key) ‖ cᵢ |
| W | 144 | Three 48-byte encrypted roots, including 16-byte tags |
| Q | 2,800 | 112 × 25 exponent bytes |
| Payload | 16 + message length | ChaCha20-Poly1305 with D(R, "payload" ‖ S, 32), nonce N, and associated data H ‖ W ‖ Q |

The packet is H ‖ W ‖ Q ‖ payload, with 7,780 bytes of overhead. Append a zero byte for odd packet lengths, split into equal halves and compute the bytewise XOR for part 3. Each part begins with `XS-PART1`, one index byte (0–2), SHA-256 of the unpadded packet and the 8-byte unpadded length. Verify zero padding and the digest after reconstruction. The digest alone cannot authenticate the packet.

## Streaming split files in 0.5.0

XSIAR streams split files above 16 MiB in 4 MiB blocks. Armour streams 1 MiB chunks. Both file formats encode lengths up to 2⁶⁴ − 1 bytes. Free space, OS and filesystem limits apply. Messages, XSB conversion and the in-memory split API retain a 16 MiB plaintext limit.

Each large part begins with `XS-FILE1`, followed by part records in sequence. Every block uses fresh encapsulations, root, nonce and phase symbols. Inside each reconstructed packet, `XSIARF1!` replaces `XSIAR02!` as the authenticated header and KDF domain. A standalone packet reader must reject this value. Pair wrapping authenticates Q as in version 2. The plaintext is `XS-FILE1` followed by a random 32-byte file identifier shared by all blocks, the eight-byte total source length, the eight-byte zero-based index and up to 4 MiB of source bytes.

The reader checks part indices, identifier, length, order, full non-final blocks, exact final size and simultaneous end of input. It stages output until authentication completes. A keyless repair only checks public consistency. Verify with keys and the original before relying on a repair. Older readers cannot open framed files.

## Database records

The [XCQE record profile](XCQE.md#record-wire-format) adds a distinct header and authenticates caller-supplied context. The generic file reader rejects this profile.

## Private-key envelope

The 55-byte fixed header contains `XS-KEY02`, a policy byte (1 phrase, 2 passkey, 3 both), 32 salt bytes, 12 nonce bytes and a two-byte credential ID length. Append the credential ID (0 for phrase only, otherwise 1–1023 bytes). Authenticate the complete header as associated data. The remaining 80 bytes are a 64-byte ML-KEM seed encrypted with ChaCha20-Poly1305 and its tag.

- A passphrase contributes 32 Argon2id bytes from exact UTF-8, the salt, 64 MiB, 3 iterations and 4 lanes.
- A passkey contributes 32 WebAuthn PRF bytes evaluated on SHA-256(`XS-KEY02/prf/` ‖ salt).
- Use available contributions in that order as HKDF-SHA-512 input. Use SHA-256 of the complete key header for salt and `XS-KEY02/private` for info. Output 32 bytes.

## References

[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [ML-KEM API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/) · [HKDF](https://www.rfc-editor.org/rfc/rfc5869) · [ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439) · [Argon2](https://www.rfc-editor.org/rfc/rfc9106) · [Quantum secret sharing](https://arxiv.org/abs/quant-ph/9901025)
