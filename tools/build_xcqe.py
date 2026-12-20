"""Build the separately installed XCQE application library from shared sources."""

import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

MODULES = (
    "aead",
    "core",
    "errors",
    "format",
    "kdf",
    "kem",
    "keys",
    "keystore",
    "lifecycle",
    "memory",
    "passkeys",
    "sign",
    "suites",
)


def build() -> None:
    """Package one explicit implementation. Never switch the native app's backend."""
    root = Path(__file__).resolve().parents[1]
    src = root / "src/xsiar"
    project = tomllib.loads((root / "pyproject.toml").read_text("utf8"))["project"]
    if project["dependencies"] != ["cryptography==51.0.1"]:
        raise RuntimeError("Recheck XCQE dependencies before building")
    out = root / "dist/xcqe"
    with TemporaryDirectory() as directory:
        stage = Path(directory)
        pkg = stage / "xsiar_xcqe"
        pkg.mkdir()
        for name in MODULES:
            shutil.copyfile(src / f"{name}.py", pkg / f"{name}.py")
        shutil.copyfile(src / "py.typed", pkg / "py.typed")
        shutil.copyfile(src / "reference_stream.py", pkg / "stream.py")
        shutil.copyfile(root / "LICENSE", stage / "LICENSE")
        shutil.copyfile(root / "docs/STANDALONE.md", stage / "README.md")
        adapter = (src / "xcqe.py").read_text("utf8")
        if adapter.count("from .api import ") != 1:
            raise RuntimeError("Review the public adapter before packaging")
        (pkg / "__init__.py").write_text(
            adapter.replace("from .api import ", "from .core import ").replace(
                "Uses the installed native core.", "Standalone Python implementation."
            ),
            encoding="utf8",
        )
        (stage / "pyproject.toml").write_text(
            f"""
[build-system]
requires = ["setuptools==84.2.1", "wheel==0.48.0"]
build-backend = "setuptools.build_meta"
[project]
name = "xsiar-xcqe"
version = "{project["version"]}"
description = "XSIAR application encryption for files and database records"
readme = "README.md"
requires-python = ">=3.11"
license = "Apache-2.0"
license-files = ["LICENSE"]
dependencies = ["cryptography==51.0.1"]
[project.urls]
Repository = "https://github.com/s-i-a-r-r/xsiar"
[tool.setuptools]
packages = ["xsiar_xcqe"]
[tool.setuptools.package-data]
xsiar_xcqe = ["py.typed"]
""",
            encoding="utf8",
        )
        subprocess.run(
            [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out)],
            cwd=stage,
            check=True,
        )


if __name__ == "__main__":
    build()
