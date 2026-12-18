"""Run before tagging. Check metadata, docs, archives and fixture versions offline."""

from __future__ import annotations

import hashlib
import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
project = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]
version = project["version"]


def require(ok: bool, message: str) -> None:
    if not ok:
        raise SystemExit(message)


def main():
    for file in [
        "README.md",
        "PYPI.md",
        "docs/RELEASE.md",
        "CHANGELOG.md",
        "docs/VALIDATION.md",
        "docs/AUDIT.md",
        "START-HERE.md",
    ]:
        body = (root / file).read_text("utf-8")
        require(version in body, f"Missing {version} in {file}")
        for link in re.findall(r"\]\(([^)]+)\)", body):
            if not link.startswith(("https://", "http://", "#")):
                require(
                    ((root / file).parent / link.split("#")[0]).exists(),
                    f"Broken link in {file}: {link}",
                )
    for doc in ("README.md", "PYPI.md", "docs/RELEASE.md"):
        text = (root / doc).read_text("utf-8")
        for ref in re.findall(r"(?:xsiar==|xsiar-|v)(\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?)", text):
            require(ref == version, f"Stale version in {doc}: {ref}")
    require(
        project["urls"]["Repository"] == "https://github.com/s-i-a-r-r/xsiar",
        "Review publisher and project URLs before releasing a fork.",
    )
    print("Documentation and project metadata agree:", version)
    if "--docs-only" in sys.argv:
        return
    d = root / "dist"
    wheel = d / f"xsiar-{version}-py3-none-any.whl"
    source = d / f"xsiar-{version}.tar.gz"
    require(set(d.iterdir()) == {wheel, source}, "Expected one wheel and one sdist in dist/")
    with zipfile.ZipFile(wheel) as z, tarfile.open(source) as t:
        require(z.testzip() is None, "Corrupt wheel")
        prefix = f"xsiar-{version}/"
        for relative in (
            "tests/vectors/0.1.json",
            "tests/vectors/0.2.0a1.json",
            "LICENSE",
            "README.md",
            "PYPI.md",
        ):
            require(
                t.extractfile(prefix + relative).read() == (root / relative).read_bytes(),
                relative,
            )
        for name in [*z.namelist(), *t.getnames()]:
            require(
                not name.endswith(
                    (
                        ".openssh",
                        ".xhkey",
                        ".xhpub",
                        ".xsa",
                        ".xskey",
                        ".xspub",
                        ".sig",
                        ".sqlite",
                        ".xssh",
                        ".xsb",
                        ".key",
                        ".pub",
                        ".pem",
                        ".xsiar",
                        ".p12",
                        ".pyc",
                        ".env",
                        ".pypirc",
                    )
                ),
                f"Unexpected file: {name}",
            )
        for file in (root / "src/xsiar").iterdir():
            if file.is_file():
                repo = file.relative_to(root).as_posix()
                path = file.relative_to(root / "src").as_posix()
                require(
                    file.read_bytes() == z.read(path) == t.extractfile(prefix + repo).read(),
                    f"Distribution mismatch: {repo}",
                )
        require("xsiar/passkey.html" in z.namelist(), "Browser helper missing")
    for item in [wheel, source]:
        print(hashlib.sha256(item.read_bytes()).hexdigest(), item.name)


if __name__ == "__main__":
    main()
