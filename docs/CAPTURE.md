# Write-only field capture

An application can record a request before it reaches a database. The worker has a public recipient key. A separate reader has the private seed. Give the writer and reader a separate random 32-byte authentication key if a storage operator must be unable to invent new rows. The writer still sees the current request. A stolen writer authentication key enables forgery, but does not grant access to encrypted history by itself.

```mermaid
flowchart TD
  A["Writer • public capture key"] --> B["Seal request and response separately"]
  K["Shared writer authentication key"] --> B
  B --> C["Store binding, key ID, wrapped leaf and ciphertext"]
  C --> D["Reader selects a key generation"]
  E["Private capture seed"] --> D
  D --> F["Verify field tag and decompress within a limit"]
  K --> F
```

Run `python examples/capture.py` after installing the capture extra. The demo keeps both roles in one process so it can print a test result. Deploy them separately. Generate keys once per generation and store them in separate, access-controlled stores. Never use a public test vector as a real key.

## Reading Go data

Use the binary **decoded** values of the stored fields. The tuple below maps one field into XSIAR. The leaf ID must match the one bound into the row. Supply expected workspace, user, field and request IDs from a trusted lookup. Accepting all metadata from the same untrusted row allows whole-row substitution.

```python
from xsiar.capture import Binding, Reader, Record


def open_request(current, retired, auth, row, tenant, user, request):
    reader = Reader([current, retired], auth_key=auth)
    binding = Binding(1, row.epoch, row.leaf_id, tenant, user, request)
    record = Record(row.kem_key_id, row.sealed_leaf, row.request_body)
    return reader.open_field(record, binding, "request_body")
```

The writer uses `seal_field(data, public, binding, field, auth_key=auth)`. Store all three record attributes with the binding. Each call creates a new leaf. Use a unique leaf ID for a new field if your schema stores one key per field. For an existing Go schema sharing a single leaf across fields, preserve its wrapped leaf and binding on read. The writer here emits one independently wrapped field per record. Supported names are request_body, response_body, error_message, request_headers and response_headers.

## Construction and limits

1. Expand the 32-byte capture seed with SHAKE256 to 96 bytes. The first 64 seed ML-KEM-768 and the final 32 seed X25519. The cryptography HPKE suite implements X-Wing with HKDF-SHA256 and AES-256-GCM. Bind the leaf ID to the encapsulation using the upstream information string.
2. Encode the format prefix, schema number, epoch, leaf, workspace, user, request and field as length-prefixed byte strings. Lengths are four-byte big-endian. The integer components are signed 64-bit values rendered as decimal ASCII. Strings use UTF-8 and must round-trip exactly. No Unicode normalization occurs.
3. With a writer secret, compute HKDF-SHA256 using the leaf as input, the writer secret as salt and the binding as information. Explicit `auth_key=None` selects the legacy public-writer profile and HKDF-Expand with the leaf as the pseudorandom key. The profile is never auto-detected.
4. Use a separate Zstandard frame per field. Default stored blocks avoid content-dependent compression. Enable `compress=True` only if compressed size leakage is acceptable. AES-256-GCM binds the field to the same associated data with a fresh 12-byte nonce.
5. Select the generation using the first eight SHA-256 bytes of the public key as lowercase hex. Keep earlier private seeds only on the reader. Missing generation IDs fail unless `allow_unstamped=True` is set for a controlled import. Readers accept at most 32 distinct generations. Unknown stamps fail. A host key-store outage should be handled before constructing the reader. No automatic remote retries occur.

The default plaintext cap is 1 MiB, configurable to 16 MiB. The adapter accepts one frame, limits the frame window and output, and caps ciphertext at the plaintext limit plus 64 KiB. IDs are UTF-8, the leaf is 1–256 bytes, other strings at most 4,096 bytes each. Local errors raise XsiarError. Credentials in this process cannot protect against a compromised reader. No forward secrecy, deletion evidence, replay prevention or trusted time is provided.

## Reproduce the interoperability check

Obtain [the public vectors](https://github.com/Continuum-AI-Corp/scuttle/blob/main/testdata/vectors.json) from the upstream project. Run `python tools/scuttle_vectors.py /path/to/vectors.json`. The checker compares public keys, opened leaf, binding, derived key and plaintext. Eight published cases were checked. This covers reading v0 examples. It does not certify future revisions, real database schemas or every Go writer. The [wire specification](https://github.com/Continuum-AI-Corp/scuttle/blob/main/SPEC.md) is the reference. XSIAR implements this adapter separately.
