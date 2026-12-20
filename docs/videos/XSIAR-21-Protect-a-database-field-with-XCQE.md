# 21 · Protect a database field with XCQE

[Watch 00:48](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-21-Protect-a-database-field-with-XCQE.mp4) · [Subtitles](XSIAR-21-Protect-a-database-field-with-XCQE.srt) · [Reference](../XCQE.md) · [All guides](README.md)

Start Python from the repository root and complete guide 19 first. Run the SQLite command in a separate terminal. The [SQLite example](../../examples/xcqe_sqlite.py) and [event writer](../../examples/capture.py) are available in the source tree.

### 00:00 · Use signed bundles

Use the temporary keys from guide 19. Here the sender also signs the public bundles. Pin owners independently in real use.

```python
from xsiar.xcqe import Binding, Reader, Writer
from xsiar.lifecycle import issue
bundles = [issue(k, sender, f"Holder {i}")
           for i, k in enumerate(pub)]
```

### 00:09 · Define the field

Bind tenant, table, row, field and version. Allocate a stable row ID before writing.

```python
where = Binding("demo", "invoices", "42", "memo", 1)
```

### 00:15 · Seal one value

Store the packet in a binary column. Supply current revocation lists in live use. Keep private keys outside the database.

```python
writer = Writer(sender, bundles, trust)
blob = writer.seal(b"demo memo", where)
```

### 00:23 · Check the location

Rebuild the expected binding on read. A changed location needs a new packet. Guard against rollback in the application.

```python
reader = Reader(keys, trust)
assert reader.open(blob, where) == b"demo memo"
```

### 00:31 · Run the SQLite example

From the repository root, run the in-memory example. It checks the value using all three temporary keys.

```sh
python examples/xcqe_sqlite.py
```

### 00:38 · Capture one event

Use a fresh event ID for every write. In deployment, give the producer only the writer. Keep reading privileges separate.

```python
from examples.capture import capture
event = capture(writer, "demo", "evt-7", b"ready")
loc = Binding("demo", "events", "evt-7", "body", 1)
assert reader.open(event, loc) == b"ready"
```

[All videos](README.md) · [Next guide](XSIAR-22-Use-Node-js-or-standalone-XCQE.md)
