"""Compare PyPI's published records to reviewed digests. Trusts the index and TLS."""

import argparse
import base64
import json
import re
import tomllib
from pathlib import Path
from urllib.request import urlopen

INDEX = {"pypi": "https://pypi.org", "testpypi": "https://test.pypi.org"}


def manifest(text: str, version: str, *, portable: bool = False) -> dict[str, str]:
    """Require the same release inventory as the inspector. No packages are installed."""
    expected = {}
    for row in text.splitlines():
        digest, name = row.split("  ")
        if (
            name in expected
            or not re.fullmatch("[0-9a-f]{64}", digest)
            or not re.fullmatch(
                r"xsiar-" + re.escape(version) + r"(?:-[a-zA-Z0-9_.-]+\.whl|\.tar\.gz)", name
            )
        ):
            raise ValueError("Unexpected release manifest entry")
        expected[name] = digest
    if portable:
        if set(expected) != {f"xsiar-{version}.tar.gz", f"xsiar-{version}-py3-none-any.whl"}:
            raise ValueError("Incomplete portable release manifest")
        return expected
    if len(expected) != 6 or f"xsiar-{version}.tar.gz" not in expected:
        raise ValueError("Incomplete release manifest")
    return expected


def read(url: str) -> dict:
    """Fetch public JSON over HTTPS. No account credentials are sent."""
    with urlopen(url, timeout=15) as response:
        if response.geturl() != url:
            raise ValueError("Unexpected registry redirect")
        return json.load(response)


def check(index: str, version: str, expected: dict[str, str]) -> None:
    """Check registry metadata and claimed subjects. Does not verify signatures locally."""
    base = INDEX[index]
    release = read(f"{base}/pypi/xsiar/{version}/json")
    files = release["urls"]
    if (
        release["info"]["name"] != "xsiar"
        or release["info"]["version"] != version
        or len(files) != len(expected)
        or any(f["yanked"] for f in files)
        or {f["filename"]: f["digests"]["sha256"] for f in files} != expected
    ):
        raise ValueError("Index files differ from reviewed packages")
    publisher = {
        "kind": "GitHub",
        "repository": "s-i-a-r-r/xsiar",
        "workflow": "release.yml",
        "environment": index,
    }
    for name, digest in expected.items():
        records = read(f"{base}/integrity/xsiar/{version}/{name}/provenance")
        found = False
        for bundle in records["attestation_bundles"]:
            if not publisher.items() <= bundle["publisher"].items():
                continue
            for att in bundle["attestations"]:
                envelope = att["envelope"]
                statement = json.loads(base64.b64decode(envelope["statement"], validate=True))
                if (
                    envelope["signature"]
                    and statement["_type"] == "https://in-toto.io/Statement/v1"
                    and statement["predicateType"]
                    == "https://docs.pypi.org/attestations/publish/v1"
                    and statement["subject"] == [{"name": name, "digest": {"sha256": digest}}]
                ):
                    found = True
        if not found:
            raise ValueError(f"Missing matching publication record for {name}")
        print(f"{index} publisher and SHA-256 metadata matched {name}")


def main() -> None:
    """Read the tagged version from its manifest. Never upload or trigger a retry."""
    parser = argparse.ArgumentParser()
    parser.add_argument("index", choices=INDEX)
    parser.add_argument("checksums", type=Path)
    parser.add_argument("--portable", action="store_true")
    args = parser.parse_args()
    version = tomllib.loads(Path("pyproject.toml").read_text("utf8"))["project"]["version"]
    check(
        args.index,
        version,
        manifest(args.checksums.read_text("utf8"), version, portable=args.portable),
    )


if __name__ == "__main__":
    main()
