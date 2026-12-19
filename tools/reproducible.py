"""Prepare unsigned workspace wheels for reproducibility checks. No signing or publication."""

import base64
import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path


def fingerprint(data: bytes) -> str:
    """Compute the wheel RECORD digest. This does not establish origin."""
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def canonical_bom(data: bytes) -> bytes:
    """Remove only checkout-specific references. Preserve third-party dependency evidence."""
    original = json.loads(data)
    if original.get("bomFormat") != "CycloneDX":
        raise ValueError("Missing CycloneDX inventory")
    names = set()

    def stable(match: re.Match[bytes]) -> bytes:
        """Assign the same local crate identifier everywhere. No external names are changed."""
        name = match[1]
        names.add(name)
        return b"urn:xsiar:workspace:" + name + b":" + match[2]

    result = re.sub(
        rb'path[+]file:///[^"\\]+?/rust/(xsiar-core|xsiar-py)#([0-9A-Za-z.\-]+)', stable, data
    )
    if names != {b"xsiar-core", b"xsiar-py"} or b"path+file://" in result:
        raise ValueError("Unexpected local source references")
    if json.loads(result).keys() != original.keys():
        raise ValueError("Inventory structure changed")
    return result


def normalize(source: Path, directory: Path) -> Path:
    """Validate a fresh unsigned wheel and write a separate copy. Never repair a damaged input."""
    directory.mkdir(parents=True, exist_ok=True)
    out = directory / source.name
    with zipfile.ZipFile(source) as archive:
        entries = archive.namelist()
        if len(set(entries)) != len(entries) or any(
            k.endswith(("RECORD.jws", "RECORD.p7s")) for k in entries
        ):
            raise ValueError("Unexpected or signed input")
        (record,) = [k for k in entries if k.endswith(".dist-info/RECORD")]
        (inventory,) = [
            k for k in entries if k.endswith(".dist-info/sboms/xsiar-py.cyclonedx.json")
        ]
        rows = list(csv.reader(io.StringIO(archive.read(record).decode())))
        if sorted(row[0] for row in rows) != sorted(entries):
            raise ValueError("Unexpected RECORD inventory")
        for row in rows:
            name, digest, length = row
            if name == record:
                if digest or length:
                    raise ValueError("Unexpected RECORD self-reference")
                continue
            data = archive.read(name)
            if digest != fingerprint(data) or length != str(len(data)):
                raise ValueError("Wheel integrity mismatch")
            if name == inventory:
                canonical = canonical_bom(data)
                row[1:] = [fingerprint(canonical), str(len(canonical))]
        csvbuf = io.StringIO(newline="")
        csv.writer(csvbuf, lineterminator="\n").writerows(rows)
        changed = {record: csvbuf.getvalue().encode(), inventory: canonical}
        with zipfile.ZipFile(out, "x") as target:
            for entry in archive.infolist():
                name = entry.filename
                contents = changed[name] if name in changed else archive.read(name)
                target.writestr(entry, contents)
    return out


def main() -> None:
    """Compare complete wheels from two independent builds. No platform-wide assurance."""
    a, b = (normalize(Path(x), Path(x).parent / "normalized") for x in sys.argv[1:])
    if a.name != b.name or a.read_bytes() != b.read_bytes():
        raise SystemExit("Rebuilt wheels differ.")
    print(hashlib.sha256(a.read_bytes()).hexdigest(), a.name)


if __name__ == "__main__":
    main()
