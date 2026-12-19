# Python API

Install the [XSIAR package](../START-HERE.md). Use [xsiar.xcqe](XCQE.md) for signed-bundle policy. The functions below are low-level building blocks. Bare public key objects have no validity dates or revocation history.

```python
import xsiar

keys = [xsiar.generate_keypair() for _ in range(3)]
sender = xsiar.generate_signing_key()
recipients = [key.public_key() for key in keys]
packet = xsiar.encrypt(b"example", recipients, signer=sender)
trust = [sender.public_key()]
info = xsiar.verify(packet, trust)
assert info.recipient_count == 3
assert xsiar.decrypt(packet, keys, trusted_signers=trust) == b"example"
```

This short example has no persistent key storage. Use the CLI for protected long-lived key files. Never log seeds or save plaintext keys.

| Operation | Contract |
| --- | --- |
| `generate_keypair()`, `generate_signing_key()` | Independently generated recipient or signer. Use .public_key() to derive a handle and .export_public() to serialize public bytes. |
| `encrypt`, `decrypt` | Small binary payloads. Supply signer on write and trusted_signers on read. An optional passphrase is additional to every key. The default size limit applies after padding. |
| `inspect`, `verify` | Structural metadata versus authenticated origin. Verification requires the exact context. Neither opens the payload. |
| `encrypt_record`, `decrypt_record` | Required context, signed record profile. Prefer the Binding API for application fields. |
| `xsiar.stream.seal_stream`, `open_stream` | File-like objects, 64 KiB chunks. Supply the true input size to seal. Open into private staging and publish only after the function returns successfully. |
| `contribute`, `combine_contributions` | Small signed packets only. Pin the designated combiner and sender. All contributions are mandatory. |

Handle `xsiar.XsiarError` generically. Do not return partial output. The API’s explicit unsigned research option lacks attribution. The CLI and record interface require signatures.
