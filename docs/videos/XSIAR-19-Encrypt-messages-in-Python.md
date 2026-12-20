# 19 · Encrypt messages in Python

[Watch 00:49](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-19-Encrypt-messages-in-Python.mp4) · [Subtitles](XSIAR-19-Encrypt-messages-in-Python.srt) · [Reference](../API.md) · [All guides](README.md)

The next two guides reuse this Python session. These temporary keys are for test data only.

### 00:00 · Create temporary keys

Run these snippets in one Python session with disposable data. The keys will disappear when the session ends.

```python
import xsiar
keys = [xsiar.generate_keypair() for _ in range(2)]
sender = xsiar.generate_signing_key()
```

### 00:07 · Separate public keys

Prepare the recipient public keys. In a real app, confirm the sender independently and use signed bundles for policy.

```python
pub = [k.public_key() for k in keys]
trust = [sender.public_key()]
```

### 00:15 · Seal bytes

Encode text as bytes first. Keep small messages within 16 MiB after padding. For larger data, use guide 20.

```python
data = "sample".encode("utf-8")
packet = xsiar.encrypt(data, pub, signer=sender)
```

### 00:22 · Verify the packet

Check the signatures and expected holder count. Inspect alone gives untrusted metadata.

```python
info = xsiar.verify(packet, trust)
assert info.recipient_count == 2
```

### 00:28 · Read the message

Supply all private keys. Handle XsiarError without exposing partial output or logging the message.

```python
opened = xsiar.decrypt(
    packet, keys, trusted_signers=trust)
assert opened == data
```

### 00:35 · Bind a record

For a record, supply a stable context. Prefer the structured Binding in guide 21 for database fields.

```python
ctx = b"demo/invoices/42/memo/v1"
row = xsiar.encrypt_record(
    data, pub, signer=sender, context=ctx)
```

### 00:42 · Read that record

Reconstruct the same context from trusted application state. Message and record operations are separate.

```python
assert xsiar.decrypt_record(
    row, keys, context=ctx,
    trusted_signers=trust) == data
```

[All videos](README.md) · [Next guide](XSIAR-20-Stream-through-the-Python-API.md)
