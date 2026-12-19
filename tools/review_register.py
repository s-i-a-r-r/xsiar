"""Reconcile the locked registry archives and Cargo Vet evidence without granting trust."""

import argparse
import csv
import hashlib
import io
import json
import subprocess
import tomllib
from pathlib import Path


def command(*args: str) -> dict:
    """Require offline metadata. This does not authorize build scripts."""
    return json.loads(subprocess.check_output(["cargo", *args]))


def build() -> tuple[str, int]:
    """Check every registry archive and list unresolved criteria. No exemptions or attestations."""
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    config = tomllib.loads(Path("supply-chain/config.toml").read_text())
    if config.get("exemptions") or config.get("policy"):
        raise ValueError("Review rules changed. Validate the register policy first.")
    data = command("metadata", "--format-version", "1", "--locked", "--offline")
    packages = {p["id"]: p for p in data["packages"]}
    by_name = {(p["name"], p["version"]): p for p in packages.values() if p["source"]}
    if len(by_name) != sum(bool(p["source"]) for p in packages.values()):
        raise ValueError("Ambiguous registry origin")
    direct = {
        dep
        for node in data["resolve"]["nodes"]
        if node["id"] in data["workspace_members"]
        for dep in node["dependencies"]
    }
    vet = subprocess.run(
        ["cargo", "vet", "--locked", "--frozen", "--output-format", "json"],
        capture_output=True,
        check=False,
    )
    result = json.loads(vet.stdout)
    if vet.returncode and result.get("conclusion") != "fail (vetting)":
        raise RuntimeError("Could not evaluate vetting")
    missing = {(p["name"], p["version"]): p["missing_criteria"] for p in result.get("failures", [])}
    if bool(missing) != bool(vet.returncode) or not missing.keys() <= by_name.keys():
        raise ValueError("Unexpected Cargo Vet results")
    rows = []
    for item in lock["package"]:
        if not item.get("source"):
            continue
        if item["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("Unknown registry")
        key = item["name"], item["version"]
        pkg = by_name[key]
        folder = Path(pkg["manifest_path"]).parent
        archive = folder.parents[2] / "cache" / folder.parent.name / (folder.name + ".crate")
        with archive.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if digest != item["checksum"]:
            raise ValueError("Archive checksum mismatch")
        kinds = {kind for target in pkg["targets"] for kind in target["kind"]}
        rows.append(
            (
                *key,
                "direct" if pkg["id"] in direct else "transitive",
                "+".join(sorted(kinds & {"custom-build", "proc-macro"})) or "none",
                "missing " + "+".join(missing[key]) if key in missing else "covered",
                digest,
            )
        )
    if len(rows) != len(by_name):
        raise ValueError("Lock graph mismatch")
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        ["crate", "version", "relationship", "build_code", "cargo_vet", "archive_sha256"]
    )
    writer.writerows(sorted(rows))
    print(
        f"{len(rows)} verified archives, {len(rows) - len(missing)} covered, {len(missing)} missing."
    )
    return out.getvalue(), len(missing)


def main() -> None:
    """Check that the register is current. Release mode also requires complete evidence."""
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--release", action="store_true")
    options = parser.parse_args()
    path = Path("supply-chain/review.csv")
    content, missing = build()
    if options.write:
        path.write_bytes(content.encode())
    elif path.read_text() != content:
        raise SystemExit("The dependency review register is out of date.")
    if options.release and missing:
        raise SystemExit("Release blocked by unresolved Cargo Vet criteria.")


if __name__ == "__main__":
    main()
