"""Build the portable PyPI edition from an explicit source list. No native fallback."""

import base64
import csv
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory

import tomli_w
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text("utf8"))["project"]
STEM = "xsiar-" + PROJECT["version"]
WHEEL = STEM + "-py3-none-any.whl"
SDIST = STEM + ".tar.gz"
MODULES = """__init__ __main__ aead browser cli core errors fido files format generator gui kdf kem keys
keystore legacy lifecycle memory migration passkeys reference_contributions reference_stream sign ssh suites
vault xcqe xcqe_bridge""".split()


def require(ok: bool) -> None:
    """Reject mismatches even under optimization. This does not authenticate the builder."""
    if not ok:
        raise ValueError("Portable package inventory mismatch")


def inputs() -> dict[str, bytes]:
    """Include reviewed application paths only. Never copy existing binary builds."""
    src = ROOT / "src/xsiar"
    files = {name + ".py": (src / (name + ".py")).read_bytes() for name in MODULES}
    for name in ("passkey.html", "icon.png", "py.typed"):
        files[name] = (src / name).read_bytes()
    files["api.py"] = (ROOT / "portable/api.py").read_bytes()
    files["stream.py"] = (
        b'"""Portable stream API."""\nfrom .reference_stream import inspect_stream, open_stream, seal_stream, verify_stream\n\n__all__ = ["inspect_stream", "open_stream", "seal_stream", "verify_stream"]\n'
    )
    files["contributions.py"] = (
        b'"""Portable contribution API."""\nfrom .reference_contributions import combine_contributions, contribute\n\n__all__ = ["combine_contributions", "contribute"]\n'
    )
    for name, old, new in [
        ("__init__.py", b"XSIAR native messages", b"XSIAR portable messages"),
        (
            "xcqe.py",
            b"Uses the installed native core.",
            b"Uses the portable Python implementation.",
        ),
        ("cli.py", b"Check native operations", b"Check portable operations"),
    ]:
        require(files[name].count(old) == 1)
        files[name] = files[name].replace(old, new)
    require(all(b"_native" not in v for k, v in files.items() if k.endswith(".py")))
    project = dict(PROJECT, readme="README.md", **{"license-files": ["LICENSE"]})
    project["classifiers"] = [
        c for c in project["classifiers"] if c != "Programming Language :: Rust"
    ]
    require(project["dependencies"] == ["cryptography==51.0.1"])
    config = {
        "build-system": {
            "requires": ["setuptools==84.2.1", "wheel==0.48.0"],
            "build-backend": "setuptools.build_meta",
        },
        "project": project,
        "tool": {
            "setuptools": {
                "packages": ["xsiar"],
                "package-dir": {"": "src"},
                "package-data": {"xsiar": ["passkey.html", "icon.png", "py.typed"]},
            }
        },
    }
    return {
        "pyproject.toml": tomli_w.dumps(config).encode(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "README.md": (ROOT / "portable/README.md").read_bytes(),
        **{"src/xsiar/" + n: v for n, v in files.items()},
    }


def metadata(raw: bytes) -> None:
    """Verify dependency pins and metadata. No dependency code is imported from the wheel."""
    msg = BytesParser().parsebytes(raw)
    require(msg.get_all("Name") == ["xsiar"] and msg.get_all("Version") == [PROJECT["version"]])
    require(msg.get_all("Requires-Python") == [PROJECT["requires-python"]])
    extras = PROJECT["optional-dependencies"]
    require(sorted(msg.get_all("Provides-Extra", [])) == sorted(extras))
    expected = PROJECT["dependencies"] + [
        f'{dep}; extra == "{extra}"' for extra, deps in extras.items() for dep in deps
    ]
    actual = msg.get_all("Requires-Dist", [])
    require(
        len(expected) == len(actual)
        and set(map(Requirement, expected)) == set(map(Requirement, actual))
    )
    require(
        msg.get_payload(decode=True).strip() == (ROOT / "portable/README.md").read_bytes().strip()
    )


def verify(out: Path) -> None:
    """Match archive bytes to the source manifest and validate every RECORD digest."""
    require(sorted(p.name for p in out.iterdir()) == sorted([WHEEL, SDIST]))
    files = inputs()
    with tarfile.open(out / SDIST) as tar:
        require(len(tar.getnames()) == len(set(tar.getnames())))
        for member in tar:
            require(member.name == STEM or member.name.startswith(STEM + "/"))
            require(
                (member.isfile() or member.isdir())
                and ".." not in member.name.split("/")
                and "\\" not in member.name
            )
            if member.isfile():
                name = member.name[len(STEM) + 1 :]
                require(
                    name in files
                    or name in {"setup.cfg", "PKG-INFO"}
                    or name.startswith("src/xsiar.egg-info/")
                )
        for name, raw in files.items():
            require(tar.extractfile(STEM + "/" + name).read() == raw)
        metadata(tar.extractfile(STEM + "/PKG-INFO").read())
    with zipfile.ZipFile(out / WHEEL) as z:
        info = STEM + ".dist-info/"
        inventory = {n[4:]: raw for n, raw in files.items() if n.startswith("src/")}
        names = set(inventory) | {
            info + n
            for n in (
                "METADATA",
                "WHEEL",
                "entry_points.txt",
                "licenses/LICENSE",
                "top_level.txt",
                "RECORD",
            )
        }
        require(len(names) == len(z.namelist()) and names == set(z.namelist()))
        for name, raw in inventory.items():
            require(z.read(name) == raw)
        metadata(z.read(info + "METADATA"))
        require(BytesParser().parsebytes(z.read(info + "WHEEL")).get_all("Tag") == ["py3-none-any"])
        record = info + "RECORD"
        rows = list(csv.reader(io.StringIO(z.read(record).decode())))
        require(sorted(r[0] for r in rows) == sorted(names))
        for name, digest, size in rows:
            data = z.read(name)
            expected_digest = (
                base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            )
            require(
                (digest, size)
                == (("", "") if name == record else ("sha256=" + expected_digest, str(len(data))))
            )


def build(out: Path) -> None:
    """Build the wheel from the source archive and compare an independent wheel build."""
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()))
    env = dict(os.environ, SOURCE_DATE_EPOCH="1704067200", PYTHONHASHSEED="0")
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        for name, raw in inputs().items():
            target = stage / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(raw)
        cmd = [sys.executable, "-m", "build", "--no-isolation"]
        subprocess.run([*cmd, "--outdir", str(out)], cwd=stage, env=env, check=True)
        verify(out)
        subprocess.run([*cmd, "--wheel", "--outdir", "second"], cwd=stage, env=env, check=True)
        require((stage / "second" / WHEEL).read_bytes() == (out / WHEEL).read_bytes())


if __name__ == "__main__":
    dest = Path(sys.argv[2])
    if sys.argv[1] == "build":
        build(dest)
    else:
        require(sys.argv[1] == "verify")
        verify(dest)
    for path in sorted(dest.iterdir()):
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ")
