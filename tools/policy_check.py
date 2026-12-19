"""Regression check for disallowed features and missing evidence. No security proof."""

import ast
import re
from pathlib import Path


def main() -> None:
    """Inspect names and options. This cannot establish semantics."""
    for path in [
        "tests/vectors/" + name + ".json"
        for name in ("signed-packets", "rfc", "standards", "0.1", "0.2.0a1")
    ] + [
        "tests/test_fuzz.py",
        "tests/test_standards.py",
        "fuzz/fuzz_targets/packet.rs",
        "fuzz/fuzz_targets/bundle.rs",
    ]:
        if not Path(path).is_file() or not Path(path).stat().st_size:
            raise SystemExit(path)
    forbidden = re.compile(
        r"(?i)(shamir|threshold|escrow|master[_-]?key|backup[_-]?recipient|admin[_-]?override|recovery[_-]?(key|code)|m[_-]of[_-]n|repair|pair[_-]?wrap)"
    )
    for p in Path("src/xsiar").rglob("*.py"):
        for node in ast.walk(ast.parse(p.read_text(encoding="utf8"))):
            name = getattr(node, "id", getattr(node, "name", ""))
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.startswith("--")
            ):
                name = node.value
            if isinstance(name, str) and forbidden.search(name):
                raise SystemExit(str(p))
    for p in Path("rust").rglob("*.rs"):
        for line in p.read_text(encoding="utf8").splitlines():
            if forbidden.search(line.split("//", 1)[0]):
                raise SystemExit(str(p))
    for p in [Path("README.md"), *Path("docs").glob("*.md")]:
        if re.search(
            r"(?i)(--(threshold|escrow|recover-key|backup-recipient)|enable (threshold|escrow)|add a backup recipient)",
            p.read_text(encoding="utf8"),
        ):
            raise SystemExit(str(p))


if __name__ == "__main__":
    main()
