# 20 · Stream through the Python API

[Watch 00:33](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-20-Stream-through-the-Python-API.mp4) · [Subtitles](XSIAR-20-Stream-through-the-Python-API.srt) · [Reference](../API.md) · [All guides](README.md)

Run guide 19 first. The in-memory buffers here demonstrate the API. For large inputs, use file handles and private temporary storage.

### 00:00 · Prepare a sample

Continue guide 19 in the same session. This tiny in-memory example also works with file handles.

```python
from io import BytesIO
from xsiar import stream
src = BytesIO(data)
sealed = BytesIO()
```

### 00:06 · Write the stream

Supply the exact byte count and the public recipients. The writer processes data in 64 KiB chunks.

```python
stream.seal_stream(
    src, sealed, len(data), pub, signer=sender)
```

### 00:13 · Verify the sender

Rewind the input before checking the signatures. Stop on any error.

```python
sealed.seek(0)
stream.verify_stream(sealed, trust)
```

### 00:19 · Open into staging

Rewind again. Open into private staging with every key. Keep staged output private until the call finishes.

```python
sealed.seek(0)
staged = BytesIO()
stream.open_stream(
    sealed, staged, keys, trusted_signers=trust)
```

### 00:26 · Compare the result

For real files, publish the staged copy only after successful completion. Discard partial output on failure.

```python
assert staged.getvalue() == data
```

[All videos](README.md) · [Next guide](XSIAR-21-Protect-a-database-field-with-XCQE.md)
