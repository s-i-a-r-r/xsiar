"""Build and smoke-test a private evaluation application. Does not publish or sign."""

import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path


def main() -> None:
    """Freeze the installed wheel and test its offline entry point. No hardware validation."""
    base = Path("build/desktop")
    release = base / "dist"
    base.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onedir",
        "--noupx",
        "--distpath",
        str(release),
        "--workpath",
        str(base / "temp"),
        "--specpath",
        str(base),
        "--name",
        "XSIAR",
        "--collect-data",
        "xsiar",
        "--collect-submodules",
        "fido2",
        "--icon",
        str(Path("src/xsiar/icon.png").resolve()),
        "tools/desktop_entry.py",
    ]
    if sys.platform == "linux":
        command = command[: command.index("--icon")] + [command[-1]]
    subprocess.run(command, check=True)
    root = release / "XSIAR"
    binary = root / ("XSIAR.exe" if os.name == "nt" else "XSIAR")
    if sys.platform == "darwin":
        root = release / "XSIAR.app"
        binary = root / "Contents/MacOS/XSIAR"
    subprocess.run(
        [str(binary.resolve()), "--smoke-test"],
        check=True,
        timeout=90,
        env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
    )
    name = Path("dist") / f"XSIAR-v3-evaluation-{sys.platform}"
    name.parent.mkdir(exist_ok=True)
    if sys.platform == "darwin":
        bundle = Path(str(name) + ".zip")
        subprocess.run(
            ["/usr/bin/ditto", "-c", "-k", "--keepParent", str(root), str(bundle)], check=True
        )
    else:
        bundle = Path(
            shutil.make_archive(
                str(name), "zip" if os.name == "nt" else "gztar", release, root.name
            )
        )
    with bundle.open("rb") as source:
        digest = sha256()
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    Path(str(bundle) + ".sha256").write_text(digest.hexdigest() + "  " + bundle.name + "\n")


if __name__ == "__main__":
    main()
