# XSIAR Core Quantum Encryption (XCQE)

[Single-file source](../src/xsiar/xcqe.py) · [Equations and packet layout](FORMAT.md) · [SQLite example](../examples/xcqe_sqlite.py) · [Node.js adapter](../examples/xcqe_node.mjs) · [Tests](../tests/test_xcqe.py)

XCQE is the encryption module shared by XSIAR file recovery and the application APIs. It implements a custom two-of-three construction. The name refers to the mathematical model. It runs on conventional CPUs. Independent review of the composition is pending. Keep separate backups and evaluate the threat model before relying on it for sensitive production data.

## Install and try

Use Python 3.11–3.15. Install `python -m pip install "xsiar==0.7.0"`. For an embedded Python application, you can instead copy [xcqe.py](../src/xsiar/xcqe.py) with the [Apache license](../LICENSE), install `cryptography>=51.0.1` and change the import to `import xcqe`. No desktop interface, filesystem access, account, network or Qt installation is required by the core. Pin and verify the source you deploy. Track security updates for vendored copies.

```python
from xsiar import xcqe

# Disposable sample. These keys disappear on exit.
keys = [xcqe.generate_key() for _ in range(3)]
public = [key.public_key() for key in keys]
context = b'["orders-v1","north","orders",42,"memo",1]'
parts = xcqe.encrypt_record(b"example memo", public, context=context)
value = xcqe.decrypt_record([parts[0], parts[2]], keys[1:], context=context)
assert value == b"example memo"
```

A, B and C identify distinct holders. Each has a public encryption key and its own private key. Use all three public keys to write. A reader needs any two private keys and any two parts. The key letters are independent of part numbers. Both unlocked keys coexist in the reader process. This protocol does not enforce two live approvals or perform distributed threshold decryption.

## Pick an API

| Need | Write | Read or recover |
| --- | --- | --- |
| Interoperate with small desktop split files | `encrypt(data, public)` | `decrypt(pair, keys)`, `verify(pair, keys)`, `repair(pair)` |
| Attach ciphertext to one database field | `encrypt_record(data, public, context=expected)` | `decrypt_record(pair, keys, context=expected)`, `repair_record(pair)` |
| Protect a consistent database dump, key export or large file | [Streaming file workflow](RECOVERY.md) | CLI or desktop recovery |
| Keep one encrypted file with a password or recipient key | [Armour](ARMOUR.md) | `check` and `unarmour` |

Both in-memory writers accept 0–16 MiB and return a tuple of three byte strings. Store those bytes exactly. Each part is 49 + ceil((7,780 + plaintext length)/2) bytes. The three parts of a 64-byte field take 11,913 bytes in total. For many tiny fields, consider a consistent batch export. Benchmark latency and storage overhead first. Use the file workflow for large binary objects. Never concatenate unauthenticated, independently encrypted chunks.

Readers return bytes only after authentication. `verify` returns plaintext length. All repair calls reconstruct a missing part by public consistency alone. Follow repair with a keyed read. Handle `xcqe.XsiarError` by failing closed, preserving inputs and checking key membership, current context and version. Never silently use plaintext or an older record on failure.

## What the three calculations do

1. A nonlinear cubic phase term masks base-five symbols under fresh per-packet coefficients. The reader reconstructs symbols that participate in payload key derivation.
2. The three-carrier model gives a phase table indexed by the carrier variables. XSIAR authenticates that table and checks canonical re-encoding. The three stored byte parts use ordinary XOR parity. The [simulator](../tools/quantum_check.py) tests the ideal mathematical model separately.
3. Three ML-KEM-1024 encapsulations supply pairwise secrets. HKDF-SHA-512 derives three keys, one per pair. Each wraps the same fresh root with ChaCha20-Poly1305. A separate derived key encrypts the actual payload. The authenticated wrapping adapts the original XOR sketch.

The post-quantum key mechanism is [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final). The data cipher is [ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439). No additional secrecy is assumed from the simulated model. XCQE has a custom format and has no standard SSH, TLS or AES algorithm identifier.

## Protect a database

Run `python examples/xcqe_sqlite.py` from the repository after installing the package. The example writes three BLOBs in one transaction, restores from parts 1 and 3 and rejects copying the ciphertext to another row. The in-memory table demonstrates the API. All three columns share one failure domain.

1. Authenticate and authorize the request. Resolve a trusted current version and the intended tenant, table, primary key and field. Choose a fixed, unambiguous encoding of those values, including a schema identifier. The sample uses compact JSON arrays of strings and integers. Reconstruct the exact context bytes independently on read. A stored row alone cannot be the authority for its expected context.
2. Pin three verified public keys for the writer. Keep private keys and their unlock factors outside the database. Use `xsiar keygen` on separate holder devices, then [load keys](API.md) in a trusted reader. Approve rotation using your own access controls.
3. Store all parts atomically or commit a versioned manifest only after all stores succeed. Use separate fault domains for actual redundancy. Protect metadata and backups. For legacy data, verify decryption against a trusted original before switching readers. Use conditional updates to reject concurrent changes.
4. For a key change, decrypt with an authorized old pair, encrypt to a verified new trio and a new version, test and commit. Preserve the older recovery path according to retention policy. Changing a private key password alone leaves other copies valid.
5. Any public-key holder can create a new valid record. Use an authenticated writer or a separate trusted signature over the complete record and its context. Prevent rollback with trusted version state outside attacker-controlled storage. Encryption cannot stop deletion, a compromised reader, unauthorized application queries or exposure of older plaintext backups.

## Record wire format

The record profile uses the [version 2 layout](FORMAT.md) with the eight-byte magic `XCQER01!` in H and in the HKDF domain. Context is a required 1–65,536 byte value. Compute B = SHA-256(ASCII("XCQER01!/context") || context). Append B to each wrap’s associated data after Q and to the payload associated data after Q. Neither B nor the context is serialized in the packet. Other profiles cannot decode records. A record is intentionally unusable in the ordinary file reader, which has no trusted row identity.

## Integrate from another language

The package includes `python -I -m xsiar.xcqe_bridge`. Use an absolute path to a trusted interpreter with XSIAR installed. Spawn without a shell, send one JSON object through a private stdin pipe, close it, check exit status and parse stdout only on success. Encode binary values in standard Base64. Requests have a 48 MiB ceiling including JSON. No HTTP service runs.

| Operation | Request fields | Reply |
| --- | --- | --- |
| encrypt | `op` = `encrypt`, `context`, `data`, `public` array of three Base64 public PEM files | `parts` array of three Base64 strings |
| decrypt | `op` = `decrypt`, `context`, `parts` array of two Base64 strings, `private` array of two objects containing Base64 `key` and UTF-8 `passphrase` | Base64 `data` |

For Node.js, import `encryptRecord` and `decryptRecord` from [the adapter](../examples/xcqe_node.mjs). Pass Buffers for binary arguments and strings for passphrases. The synchronous sample belongs in a worker. The helper supports passphrase-protected XSIAR `.key` files. It receives both protected files and unlock factors in process memory. Never expose it as a public endpoint or log its payloads, errors with input attached, or child-process objects. Use the Python API with a provider for device-bound policies.

A native port needs independent implementation review and interoperability tests. XCQE does not automatically plug into SSH, a database engine, a cloud KMS or a hardware security module.
