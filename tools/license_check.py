"""Verify the Apache license in XSIAR sources and distributions. No legal opinion."""

import hashlib
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

# Canonical Apache License 2.0 text from https://www.apache.org/licenses/LICENSE-2.0.txt
APACHE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def check_text(raw: bytes) -> None:
    """Require the complete license text, allowing only line-ending differences."""
    if hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() != APACHE_SHA256:
        raise ValueError("Apache-2.0 license text is missing or modified")


def check_metadata(raw: bytes) -> None:
    """Reject conflicting package declarations. Does not resolve transitive licenses."""
    msg = BytesParser().parsebytes(raw)
    if (
        msg.get_all("License-Expression") != ["Apache-2.0"]
        or msg.get_all("License-File") != ["LICENSE"]
        or msg.get_all("License")
    ):
        raise ValueError("The package must declare Apache-2.0 and include LICENSE")


def check_repo(root: Path) -> str:
    """Check both manifests and every workspace member. Does not run third-party code."""
    check_text((root / "LICENSE").read_bytes())
    project = tomllib.loads((root / "pyproject.toml").read_text("utf8"))["project"]
    workspace = tomllib.loads((root / "Cargo.toml").read_text("utf8"))["workspace"]
    package = workspace["package"]
    if project["license"] != "Apache-2.0" or package["license"] != project["license"]:
        raise ValueError("Conflicting license declarations")
    if package["version"] != project["version"]:
        raise ValueError("Package versions differ")
    for name in workspace["members"]:
        member = tomllib.loads((root / name / "Cargo.toml").read_text("utf8"))["package"]
        if member["license"] != {"workspace": True} or member["version"] != {"workspace": True}:
            raise ValueError("Check Rust workspace inheritance")
    return str(project["version"])


def check_archive(path: Path, name: str, version: str) -> None:
    """Read license materials without unpacking. Separate checks verify wheel integrity."""
    root = f"{name}-{version}"
    if path.name.endswith(".whl"):
        with zipfile.ZipFile(path) as z:
            info = root + ".dist-info/"
            if len(z.namelist()) != len(set(z.namelist())):
                raise ValueError("Duplicate wheel members")
            check_text(z.read(info + "licenses/LICENSE"))
            check_metadata(z.read(info + "METADATA"))
    elif path.name == root + ".tar.gz":
        with tarfile.open(path, "r:gz") as tar:
            if len(tar.getnames()) != len(set(tar.getnames())):
                raise ValueError("Duplicate archive members")
            for item, verify in (("LICENSE", check_text), ("PKG-INFO", check_metadata)):
                entry = tar.getmember(root + "/" + item)
                if not entry.isfile() or entry.size > 1048576:
                    raise ValueError("Invalid license or metadata entry")
                stream = tar.extractfile(entry)
                if stream is None:
                    raise ValueError("Missing entry")
                with stream:
                    verify(stream.read())
    else:
        raise ValueError("Unexpected package")
    print("Apache-2.0 verified in", path.name)


if __name__ == "__main__":
    version = check_repo(Path.cwd())
    print("XSIAR", version, "Apache-2.0 source and manifest checks passed")
    for arg in sys.argv[1:]:
        item = Path(arg)
        check_archive(
            item, "xsiar_xcqe" if item.name.startswith("xsiar_xcqe-") else "xsiar", version
        )
