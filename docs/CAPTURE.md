# Write-only event capture

Provision the producer with an XCQE Writer, the signing key, trusted owners, current revocations and signed recipient bundles. Never supply it with recipient private keys. Call [capture](../examples/capture.py) before writing to a sink. Store the returned bytes and a durable event identifier. Use a fresh identifier per event.

An authorized reader supplies the trusted signer, every recipient key and the matching tenant, events table, event ID, body field and version 1. Enforce sequence, retention and replay protection separately. A compromised producer can still observe input, sign fabricated events or drop records. The current reader does not decode the old 0.7 capture protocol.
