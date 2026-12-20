# XCQE for Python applications

Use the standalone XSIAR library when your application needs signed files or database fields without installing the desktop, CLI or XSIAR Rust extension. Import it as `xsiar_xcqe`. Python 3.11 or later and a compatible build of `cryptography==51.0.1` are required. Both variants use the same packet format. Keep all key objects in the namespace that created them.

**No recovery.** Every selected recipient must be able to unlock their key. Losing a key or an additional passphrase permanently prevents access. This example creates temporary keys for a single process. Do not encrypt live records with these temporary keys. See the [validation record](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/VALIDATION.md) before deployment.

## Try a database field

```python
from xsiar_xcqe import Binding, Reader, Writer, generate_keypair, generate_signing_key
from xsiar_xcqe.lifecycle import issue

holders = [generate_keypair() for _ in range(3)]
owner = generate_signing_key()
sender = generate_signing_key()
bundles = [issue(key.public_key(), owner, f"Holder {i}") for i, key in enumerate(holders, 1)]
location = Binding("demo", "orders", "42", "note", 1)
writer = Writer(sender, bundles, [owner.public_key()])
packet = writer.seal(b"delivery confirmed", location)
reader = Reader(holders, [sender.public_key()])
assert reader.open(packet, location) == b"delivery confirmed"
```

Store the packet in a binary column. Derive the location from trusted application state on every read. Keep private keys and the sender's signing credential outside the database. Authenticate public keys separately. Supply current signed revocations to the writer. The application must prevent rollback to an older record. For streams use a private temporary destination, publishing only after open_stream returns successfully.

## Build from main

From the repository root in a clean virtual environment, run the following commands. The version here matches the current source.

```sh
python -m pip install -r requirements.lock
python tools/build_xcqe.py
python -m pip install dist/xcqe/xsiar_xcqe-0.8.1-py3-none-any.whl
python tools/check_xcqe.py
```

The separate distribution shares the reference implementation, key storage routines and signed bundle rules. It requires no Cargo workspace. The upstream cryptography package has native components and its own supply chain. Where a compatible cryptography wheel is unavailable, building that dependency may require Rust. Python cannot guarantee secret erasure or constant-time execution. This library never replaces a missing native extension in the desktop app. Its checks do not satisfy the native workspace's outstanding dependency reviews.

[Project](https://github.com/s-i-a-r-r/xsiar) · [Key management](https://github.com/s-i-a-r-r/xsiar/blob/main/docs/KEY_MANAGEMENT.md) · [Security](https://github.com/s-i-a-r-r/xsiar/blob/main/SECURITY.md)
