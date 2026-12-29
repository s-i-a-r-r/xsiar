"""Inventory the actual locked mobile dependency graph for each ABI."""
import csv
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
with (root / "supply-chain/review.csv").open(encoding="utf-8", newline="") as f:
    reviews = {(row["crate"], row["version"]): row["cargo_vet"] for row in csv.DictReader(f)}
for target in ("aarch64-linux-android", "x86_64-linux-android"):
    rows = subprocess.check_output(
        ["cargo", "tree", "--locked", "--target", target, "-p", "xsiar-core",
         "--edges", "normal,build", "--prefix", "none", "--format", "{p}"],
        text=True, cwd=root,
    )
    active = set()
    for line in rows.splitlines():
        name, version, *_ = line.split()
        if name != "xsiar-core":
            active.add((name, version.removeprefix("v")))
    if not {"ml-dsa", "libcrux-ml-kem", "argon2", "zeroize"} <= {n for n, v in active}:
        raise ValueError("Unexpected dependency graph")
    missing = sorted(p for p in active if reviews[p] != "covered")
    print(target, len(active), "external dependencies,", len(missing), "pending review")
    print("Pending", ", ".join("@".join(p) for p in missing))
