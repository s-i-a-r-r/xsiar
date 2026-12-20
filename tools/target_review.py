"""Check normal and build dependencies for every supported native wheel target."""

import csv
import subprocess
from pathlib import Path

TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
)
EXCLUDED = frozenset({"proc-macro-error2", "pkcs8", "password-hash", "phc"})
REQUIRED = frozenset({"argon2", "getrandom", "zeroize", "libcrux-ml-kem", "ml-dsa", "pyo3"})


def selected(tree: str) -> set[tuple[str, str]]:
    """Fail closed on empty or unexpected resolution. This does not confer trust."""
    packages = set()
    for line in tree.splitlines():
        name, version, *_ = line.split()
        if not version.startswith("v"):
            raise ValueError("Unexpected cargo tree format")
        packages.add((name, version[1:]))
    names = {name for name, _ in packages}
    if not REQUIRED <= names or EXCLUDED & names:
        raise ValueError(
            "Unexpected target dependencies: "
            + str(sorted((REQUIRED - names) | (EXCLUDED & names)))
        )
    return {(name, v) for name, v in packages if name not in {"xsiar-py", "xsiar-core"}}


def main() -> None:
    """Report target exposure. The entire lock still undergoes Cargo Vet separately."""
    with Path("supply-chain/review.csv").open(newline="", encoding="utf8") as f:
        register = {(r["crate"], r["version"]): r["cargo_vet"] for r in csv.DictReader(f)}
    for target in TARGETS:
        tree = subprocess.check_output(
            [
                "cargo",
                "tree",
                "--locked",
                "--offline",
                "--target",
                target,
                "-p",
                "xsiar-py",
                "--edges",
                "normal,build",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            text=True,
        )
        active = selected(tree)
        if not active <= register.keys():
            raise ValueError("Package absent from review register")
        missing = sum(register[p] != "covered" for p in active)
        print(f"{target}: {len(active)} external build or runtime crates, {missing} pending review")


if __name__ == "__main__":
    main()
