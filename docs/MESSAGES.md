# Binary messages

Use the [Python API](API.md) for local bytes. The `encrypt` function returns one binary packet. Pass every recipient key to `decrypt` alongside a trusted signer. Encrypt UTF-8 bytes explicitly for text. If the transport needs text, base64-encode the finished packet. Keep keys and passwords out of application logs.

Records require their own profile. Use the [XCQE adapter](XCQE.md) for fields, the [log capture example](../examples/capture.py) for events and the streaming API for larger payloads. Small packets have a 16 MiB limit after padding.
