"""Check an independently downloaded Scuttle testdata/vectors.json file."""

import json
import sys
from pathlib import Path

from xsiar import capture as cap
from xsiar import hybrid


def check(path):
    v = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = bytes.fromhex
    seed = raw(v["capture_seed"])
    if hybrid.public(seed) != raw(v["capture_public_key"]) or not v["cases"]:
        raise ValueError("Unexpected fixture.")
    for case in v["cases"]:
        auth = raw(case["auth_key"]) or None
        binding = cap.Binding(**case["binding"])
        field = case["field"]
        aad = binding.aad(field, auth is not None)
        record = cap.Record(
            "" if case.get("unstamped") else v["kem_key_id"],
            raw(case["sealed_leaf"]),
            raw(case["ciphertext"]),
        )
        leaf = hybrid.unwrap(seed, record.sealed_leaf, cap._info(binding))
        plain = cap.Reader([seed], auth_key=auth, allow_unstamped=True).open_field(
            record, binding, field
        )
        if any(
            actual != raw(case[name])
            for name, actual in (
                ("aad", aad),
                ("leaf_key", leaf),
                ("field_key", cap._derive(leaf, aad, auth)),
                ("plaintext", plain),
            )
        ):
            raise ValueError("Compatibility mismatch.")
    print(len(v["cases"]), "Scuttle fields verified against upstream vectors.")


if __name__ == "__main__":
    check(sys.argv[1])
