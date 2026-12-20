"""Check the build products against the checkout. This does not authenticate the builder."""

import base64
import csv
import hashlib
import io
import json
import re
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

TARGETS = frozenset({"win_amd64", "macosx_arm64", "macosx_x86_64", "manylinux", "musllinux"})


def check(condition: bool) -> None:
    """Stop on a mismatch even under python -O. Never amend an archive."""
    if not condition:
        raise ValueError("Distribution does not match the expected release")


def target(name: str, version: str) -> str:
    """Recognize only the five supported ABI targets. Does not test binary execution."""
    prefix = f"xsiar-{version}-cp311-abi3-"
    check(name.startswith(prefix) and name.endswith(".whl"))
    tags = name[len(prefix) : -4].split(".")
    platforms = set()
    for tag in tags:
        if tag == "win_amd64":
            platforms.add(tag)
        elif match := re.fullmatch(r"macosx_\d+_\d+_(arm64|x86_64)", tag):
            platforms.add("macosx_" + match[1])
        elif re.fullmatch(r"manylinux(?:1|2010|2014|_\d+_\d+)_x86_64", tag):
            platforms.add("manylinux")
        elif re.fullmatch(r"musllinux_\d+_\d+_x86_64", tag):
            platforms.add("musllinux")
        else:
            raise ValueError("Unsupported wheel tag")
    check(len(platforms) == 1)
    return platforms.pop()


def metadata(raw: bytes, version: str) -> None:
    """Check package identity and description. Does not validate marketing claims."""
    message = BytesParser().parsebytes(raw)
    check(message.get_all("Name") == ["xsiar"] and message.get_all("Version") == [version])
    project = tomllib.loads(Path("pyproject.toml").read_text("utf8"))["project"]
    check(message.get_all("Requires-Python") == [project["requires-python"]])
    extras = project["optional-dependencies"]
    check(sorted(message.get_all("Provides-Extra", [])) == sorted(extras))
    requirements = list(project["dependencies"])
    for extra, entries in extras.items():
        requirements.extend(f"{dep} ; extra == '{extra}'" for dep in entries)
    # Maturin normalizes project names to lowercase. Only allow exact version pins.
    check(
        all(
            re.fullmatch(r"[a-zA-Z0-9._-]+==[0-9]+(?:[.][0-9]+)*(?: ; extra == '[a-z0-9-]+')?", dep)
            for dep in requirements
        )
    )
    check(
        sorted(message.get_all("Requires-Dist", [])) == sorted(dep.lower() for dep in requirements)
    )
    text = message.get_payload(decode=True)
    if not isinstance(text, bytes):
        raise ValueError("Invalid package description")
    check(
        text.decode("utf8").replace("\r\n", "\n").strip()
        == Path("PYPI.md").read_text("utf8").strip()
    )


def wheel(path: Path, version: str) -> str:
    """Match contents, RECORD and inventory. Does not certify dependency safety."""
    platform = target(path.name, version)
    info = f"xsiar-{version}.dist-info/"
    with zipfile.ZipFile(path) as z:
        entries = z.namelist()
        check(len(entries) == len(set(entries)))
        check(
            all(
                not n.startswith("/") and ".." not in n.split("/") and "\\" not in n
                for n in entries
            )
        )
        metadata(z.read(info + "METADATA"), version)
        tags = BytesParser().parsebytes(z.read(info + "WHEEL")).get_all("Tag") or []
        check(set(tags) == {"cp311-abi3-" + t for t in path.stem.split("-", 4)[4].split(".")})
        record = info + "RECORD"
        rows = list(csv.reader(io.StringIO(z.read(record).decode())))
        check(sorted(row[0] for row in rows) == sorted(n for n in entries if not n.endswith("/")))
        for name, digest, size in rows:
            if name == record:
                check(not digest and not size)
                continue
            data = z.read(name)
            sha = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            check(digest == "sha256=" + sha and size == str(len(data)))
        bom = json.loads(z.read(info + "sboms/xsiar-py.cyclonedx.json"))
        check(bom["bomFormat"] == "CycloneDX" and bool(bom["components"]))
        for resource in Path("src/xsiar").iterdir():
            if resource.suffix in {".py", ".pyi", ".typed", ".png", ".html"}:
                check(z.read("xsiar/" + resource.name) == resource.read_bytes())
        check(
            sum(n.startswith("xsiar/_native.") and n.endswith((".so", ".pyd")) for n in entries)
            == 1
        )
    return platform


def source(path: Path, version: str) -> None:
    """Verify source metadata and pinned inputs without extracting or executing the tarball."""
    root = f"xsiar-{version}/"
    check(path.name == f"xsiar-{version}.tar.gz")
    with tarfile.open(path, "r:gz") as tar:
        names = tar.getnames()
        check(len(names) == len(set(names)))
        for member in tar:
            check(member.isfile() or member.isdir())
            check(
                member.name.startswith(root)
                and ".." not in member.name.split("/")
                and "\\" not in member.name
            )
        for name in [
            "PKG-INFO",
            "Cargo.lock",
            "PYPI.md",
            "src/xsiar/xcqe.py",
            "src/xsiar/gui.py",
            "formal/check.py",
            "formal/packet.pv.in",
            "formal/schedule.pv.in",
            "formal/commitment.pv",
            "formal/run.sh",
            "formal/test_checks.py",
            "docs/FORMAL.md",
        ]:
            f = tar.extractfile(root + name)
            if f is None:
                raise ValueError("Missing required source file")
            with f:
                if name == "PKG-INFO":
                    metadata(f.read(), version)
                else:
                    check(f.read() == Path(name).read_bytes())


def verify(folder: Path, mode: str) -> None:
    """Reject missing, duplicated and unexpected products. Never authorize publication."""
    version = tomllib.loads(Path("pyproject.toml").read_text("utf8"))["project"]["version"]
    paths = sorted(folder.iterdir(), key=lambda p: p.name)
    check(all(p.is_file() and not p.is_symlink() for p in paths))
    if mode == "wheel":
        check(len(paths) == 1)
        wheel(paths[0], version)
    elif mode == "source":
        check(len(paths) == 1)
        source(paths[0], version)
    else:
        check(mode == "release" and re.fullmatch(r"\d+\.\d+\.\d+", version) is not None)
        check(len(paths) == 6)
        check({wheel(p, version) for p in paths if p.suffix == ".whl"} == TARGETS)
        source(folder / f"xsiar-{version}.tar.gz", version)
    for path in paths:
        with path.open("rb") as stream:
            print(hashlib.file_digest(stream, "sha256").hexdigest(), path.name, sep="  ")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), sys.argv[2])
