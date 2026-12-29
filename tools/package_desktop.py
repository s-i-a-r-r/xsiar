"""Build and smoke-test a local desktop application. Does not publish or sign."""

import os
import platform
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import xsiar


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
        "--add-data",
        str(Path(xsiar.__file__).with_name("icon.png")) + ":xsiar",
        "--add-data",
        str(Path(xsiar.__file__).with_name("passkey.html")) + ":xsiar",
        "--add-data",
        str(Path("LICENSE").resolve()) + ":.",
        "--hidden-import",
        "xsiar._native",
        "--collect-submodules",
        "fido2",
    ]
    if sys.platform in ("win32", "darwin"):
        from desktop_icon import wrap_icon

        icon = base / ("XSIAR.ico" if sys.platform == "win32" else "XSIAR.icns")
        icon.write_bytes(wrap_icon(Path("src/xsiar/icon.png").read_bytes(), sys.platform))
        command.extend(["--icon", str(icon.resolve())])
    command.append("tools/desktop_entry.py")
    subprocess.run(command, check=True)
    root = release / "XSIAR"
    binary = root / ("XSIAR.exe" if os.name == "nt" else "XSIAR")
    if sys.platform == "darwin":
        root = release / "XSIAR.app"
        binary = root / "Contents/MacOS/XSIAR"
    with TemporaryDirectory() as temp:
        log = Path(temp, "smoke.txt")
        try:
            subprocess.run(
                [str(binary.resolve()), "--smoke-test"],
                check=True,
                timeout=90,
                env={**os.environ, "QT_QPA_PLATFORM": "offscreen", "XSIAR_TEST_LOG": str(log)},
            )
            if log.read_text().strip() != "Exit 0":
                raise RuntimeError("Incomplete smoke test.")
        finally:
            if log.exists():
                print(log.read_text())
    machine = platform.machine().lower()
    target = {
        ("linux", "x86_64"): "Linux-x64",
        ("win32", "amd64"): "Windows-x64",
        ("win32", "x86_64"): "Windows-x64",
        ("darwin", "arm64"): "macOS-Apple-Silicon",
        ("darwin", "x86_64"): "macOS-Intel",
    }.get((sys.platform, machine))
    if target is None:
        raise RuntimeError("Unsupported desktop build architecture")
    name = Path("dist") / f"XSIAR-{target}"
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
