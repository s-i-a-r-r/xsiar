"""Build native first-run launchers from the checked release wheel. Requires Go 1.26+."""

import json
import os
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    v = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    wheel = root / "dist" / f"xsiar-{v}-py3-none-any.whl"
    output = root / "release" / "desktop"
    output.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "launcher"
        shutil.copytree(root / "launcher", work, ignore=shutil.ignore_patterns("*.whl"))
        shutil.copy(wheel, work)
        for command in (["go", "test", "."], ["go", "vet", "."]):
            subprocess.run(command, check=True, cwd=work)
        targets = json.loads((work / "bootstrap.json").read_text())
        for item in targets:
            system, arch = item.split("/")
            name = {"windows": "Windows", "darwin": "macOS", "linux": "Linux"}[system]
            cpu = "x64" if arch == "amd64" else "arm64"
            ext = ".exe" if system == "windows" else ""
            target = output / f"XSIAR-{name}-{cpu}{ext}"
            if system == "windows":
                subprocess.run(
                    [
                        "go",
                        "run",
                        "github.com/akavel/rsrc@v0.10.2",
                        "-arch",
                        arch,
                        "-ico",
                        "xsiar.ico",
                        "-o",
                        f"icon_windows_{arch}.syso",
                    ],
                    cwd=work,
                    check=True,
                )
            subprocess.run(
                [
                    "go",
                    "build",
                    "-trimpath",
                    "-buildvcs=false",
                    "-ldflags=-s -w",
                    "-o",
                    str(target),
                    ".",
                ],
                cwd=work,
                check=True,
                env=dict(os.environ, CGO_ENABLED="0", GOOS=system, GOARCH=arch),
            )
            print(target.name, target.stat().st_size)


if __name__ == "__main__":
    main()
