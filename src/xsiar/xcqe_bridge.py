"""Single-request XCQE adapter for a trusted local child process.

Use private pipes. This module is not a network service. No file paths,
keys or application data are accepted on the command line.
"""

import json
import sys
from base64 import b64decode, b64encode

from . import load_public, unlock, xcqe

MAX_REQUEST = 48 << 20


def _bytes(value):
    if not isinstance(value, str):
        raise ValueError
    return b64decode(value, validate=True)


def _encode(value):
    return b64encode(value).decode("ascii")


def _list(value, count):
    if not isinstance(value, list) or len(value) != count:
        raise ValueError
    return value


def handle(request):
    """Process one record inside the calling application's trust boundary."""
    if not isinstance(request, dict):
        raise ValueError
    ctx = _bytes(request["context"])
    if not 1 <= len(ctx) <= 65536:
        raise ValueError
    if request["op"] == "encrypt":
        pub = [load_public(_bytes(v)) for v in _list(request["public"], 3)]
        parts = xcqe.encrypt_record(_bytes(request["data"]), pub, context=ctx)
        return {"parts": [_encode(p) for p in parts]}
    if request["op"] == "decrypt":
        parts = [_bytes(v) for v in _list(request["parts"], 2)]
        keys = [
            unlock(_bytes(item["key"]), passphrase=item["passphrase"])
            for item in _list(request["private"], 2)
        ]
        return {"data": _encode(xcqe.decrypt_record(parts, keys, context=ctx))}
    raise ValueError


def main():
    try:
        data = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(data) > MAX_REQUEST:
            raise ValueError
        response = handle(json.loads(data))
    except (ValueError, TypeError, KeyError, RecursionError, AttributeError, OverflowError):
        print("XCQE request rejected. Check the input, keys and context.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(json.dumps(response, separators=(",", ":")).encode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
