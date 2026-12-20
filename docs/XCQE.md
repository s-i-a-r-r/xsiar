# XCQE application integration

Both [XSIAR editions](../README.md#choose-your-edition) include `xsiar.xcqe`. Use the same imports for both. The desktop and application API use the backend you installed.

| Installation | Backend | Import |
| --- | --- | --- |
| [Python on PyPI](https://pypi.org/project/xsiar/0.8.0/) | Python with cryptography 51.0.1 | `from xsiar.xcqe import Binding, Reader, Writer` |
| [Rust build from GitHub](../START-HERE.md#rust-edition) | Compiled XSIAR core with Python bindings | `from xsiar.xcqe import Binding, Reader, Writer` |
| [Standalone XCQE](STANDALONE.md) | Python library without the CLI or desktop | `from xsiar_xcqe import Binding, Reader, Writer` |

Install the full package for your chosen backend. Copying the adapter file alone leaves out required dependencies. Keep each application's key objects in the namespace that created them. Exchange serialized packets between implementations.

## Python and SQL

Run `python examples/xcqe_sqlite.py` from the repository after installing either XSIAR edition. This creates a disposable in-memory database, signs three public bundles, inserts a sealed BLOB and verifies the value on read. Use dedicated test data. Never keep persistent rows encrypted solely to this example’s temporary keys.

```python
from xsiar.xcqe import Binding, Reader, Writer

# Supplied by the application from independently trusted sources.
writer = Writer(signer, public_bundle_bytes, trusted_bundle_owners)
where = Binding("company-7", "invoices", "42", "memo", 1)
packet = writer.seal(b"delivery received", where)

# Run in a separately authorized process with every holder present.
reader = Reader(private_keys, trusted_packet_signers)
value = reader.open(packet, where)
```

- **Writer** takes one hybrid signing key, a sequence of signed .xpk byte strings and a sequence of trusted owner verification keys. Supply the current signed revocation snapshots using `lists=`. The default suite requires ChaCha bundles. Set `suite=Suite.AES256` only with matching AES bundles.
- **Binding** encodes four nonempty UTF-8 fields with explicit lengths and an unsigned 64-bit version. Obtain the expected values from trusted application state. Do not accept replacement context from the packet. Versioning alone does not prevent rollback of the entire database.
- **Reader** takes all recipient handles and trusted signer handles. Only verified plaintext is returned. Handle `XsiarError` identically across all failures. Do not log request bodies, credentials or cleartext.
- Store the packet in a binary column. Assign a stable row identifier before encryption. When a binding changes, open under the old binding and create a fresh packet for the new binding in the same database transaction. Protect backups, temporary tables and logs separately. This API protects selected values. It does not encrypt database indexes, connections or the storage engine.
- See [capture.py](../examples/capture.py) for a log writer that never receives recipient private keys. The writer still sees original input and can sign new records.

## Node.js and other hosts

Use [xcqe_node.mjs](../examples/xcqe_node.mjs) or invoke `python -m xsiar.xcqe_bridge` as a child without a shell. The installed `xcqe` command uses the same protocol. Use a pinned absolute Python executable in a deployed service. Never expose the bridge directly as a network endpoint.

One trusted parent sends one UTF-8 JSON object through standard input, closes the pipe and reads one JSON response on standard output. Send binary values as standard base64. Maximum request size is 26 MiB. Exit 1 means the operation failed. The bridge handles software recipients only. Do not send passwords on the command line or retain child I/O in logs.

| Field | Meaning |
| --- | --- |
| binding | Object with tenant, table, row, field and integer version |
| trust | Array of base64 .xverify files for bundle owners on write or signer pins on read |
| op = encrypt | Supply signer (.xsign), password, public (array of .xpk files), data and optional suite 1 or 2, revocations and factor. Returns packet. |
| op = decrypt | Supply packet, private (array of objects containing key as .xsk and password), and factor if used. Returns data. |

The example includes a runnable test using keys named owner, a and b. Run `python tools/node_check.py` with Node.js installed. It provisions temporary credentials and passes them via pipes. Any application with access to those pipes or the host process can see their contents.

## Interoperability limits

XCQE names the application interface. The XSIAR package uses the algorithms in [the specification](FORMAT.md). It does not implement the proposed experimental six-formula extension. The old multi-part return type is gone. An encrypted value is one signed packet requiring all keys. Test against the [fixtures](../tests/vectors/README.md) before writing a native integration.
