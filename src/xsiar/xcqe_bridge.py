"""One local JSON request over pipes. No network service or path access from requests."""

import json
import sys
from base64 import b64decode, b64encode
from typing import Any

from . import keystore, xcqe
from .errors import fail, require
from .keys import HybridPrivateKey
from .lifecycle import read_bundle
from .sign import HybridSigningKey, HybridVerifyKey

MAX_REQUEST = 26 * 1024 * 1024


def _decode(value: str) -> bytes:
    """Accept standard base64 only. It provides no secrecy."""
    require(isinstance(value, str))
    return b64decode(value, validate=True)


def handle(request: dict[str, Any]) -> dict[str, str]:
    """Use caller-supplied encrypted credentials. Only trusted local processes may call this."""
    location = xcqe.Binding(**request["binding"])
    trust = [HybridVerifyKey.load(_decode(s)) for s in request["trust"]]
    require(1 <= len(trust) <= 32)
    if request["op"] == "encrypt":
        signer = keystore.unlock(_decode(request["signer"]), request["password"])
        if not isinstance(signer, HybridSigningKey):
            fail()
        writer = xcqe.Writer(
            signer,
            [_decode(s) for s in request["public"]],
            trust,
            xcqe.Suite(request.get("suite", 1)),
            [_decode(s) for s in request.get("revocations", [])],
        )
        result = writer.seal(_decode(request["data"]), location, passphrase=request.get("factor"))
        return {"packet": b64encode(result).decode()}
    require(request["op"] == "decrypt" and 2 <= len(request["private"]) <= 32)
    raw = _decode(request["packet"])
    xcqe.verify(raw, trust, context=location.encode())
    keys = []
    for item in request["private"]:
        keydata = _decode(item["key"])
        end = int.from_bytes(keydata[:2], "big") + 2
        bundle = read_bundle(keydata[2:end])
        require(bundle.kind == 1)
        key = keystore.unlock(keydata[end:], item["password"])
        if not isinstance(key, HybridPrivateKey):
            fail()
        require(key.export_public() == bundle.public.export_public())
        keys.append(key)
    data = xcqe.Reader(keys, trust).open(raw, location, passphrase=request.get("factor"))
    return {"data": b64encode(data).decode()}


def main() -> int:
    """Return one generic rejection. No request data goes to diagnostics."""
    try:
        require(not sys.stdin.isatty() and not sys.stdout.isatty())
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        require(len(raw) <= MAX_REQUEST)
        response = handle(json.loads(raw))
        sys.stdout.buffer.write(json.dumps(response, separators=(",", ":")).encode())
        return 0
    except Exception:
        print("XCQE request failed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
