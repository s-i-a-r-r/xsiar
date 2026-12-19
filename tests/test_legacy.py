import json
from base64 import b64decode
from hashlib import sha512
from itertools import combinations
from pathlib import Path

import pytest

from xsiar import XsiarError
from xsiar.legacy import Private, join_parts, old_key, read_archive


def test_archive():
    keys = [
        Private.from_seed_bytes(sha512(f"XSIAR public fixture {i}".encode()).digest())
        for i in range(3)
    ]
    for name in ("0.1", "0.2.0a1"):
        vector = json.loads((Path(__file__).parent / "vectors" / f"{name}.json").read_text())
        if "test_envelope" in vector:
            assert (
                old_key(
                    b64decode(vector["test_envelope"]), "Public regression data only"
                ).private_bytes_raw()
                == keys[0].private_bytes_raw()
            )
        for a, b in combinations(vector["parts"], 2):
            p = join_parts(b64decode(a), b64decode(b))
            for ks in combinations(keys, 2):
                assert read_archive(p, list(ks)) == b"XSIAR archival recovery check"
            with pytest.raises(XsiarError):
                read_archive(p[:-1], keys[:2])
