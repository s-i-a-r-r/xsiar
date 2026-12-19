"""Check recorded peer reviews against downloaded snapshots. No new review is granted."""

import hashlib
import sys
import tomllib
from pathlib import Path


def criteria(item: dict) -> set[str]:
    """Compare individual criteria without assuming an external trust mapping."""
    c = item["criteria"]
    return {c} if isinstance(c, str) else set(c)


def main(folder: Path) -> None:
    """Check the source snapshot, reviewer identity and scope. Does not verify reviewer judgment."""
    base = Path("supply-chain")
    sources = tomllib.loads((base / "sources.toml").read_text())
    config = tomllib.loads((base / "config.toml").read_text())
    imports = tomllib.loads((base / "imports.lock").read_text())
    if set(imports) != {"audits"} or not (
        sources.keys() == config["imports"].keys() == imports["audits"].keys()
    ):
        raise ValueError("Unexpected trust sources")
    total = 0
    for org, origin in sources.items():
        data = (folder / (org + ".toml")).read_bytes()
        if (
            config["imports"][org] != {"url": origin["url"]}
            or hashlib.sha256(data).hexdigest() != origin["sha256"]
        ):
            raise ValueError("Source snapshot mismatch for " + org)
        peer = tomllib.loads(data.decode())["audits"]
        selected = imports["audits"][org]
        if set(selected) != {"audits"}:
            raise ValueError("Unrecognized review category")
        for name, items in selected["audits"].items():
            for item in items:
                if not criteria(item) <= {"safe-to-run", "safe-to-deploy"}:
                    raise ValueError("Unexpected criteria")
                if not any(
                    criteria(item) <= criteria(candidate)
                    and all(
                        candidate.get(k) == item.get(k)
                        for k in ("version", "delta", "violation", "who", "notes")
                    )
                    for candidate in peer[name]
                ):
                    raise ValueError("Review differs from original source for " + name)
                total += 1
    print(f"Checked {total} exact or incremental reviews from {len(sources)} snapshots.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
