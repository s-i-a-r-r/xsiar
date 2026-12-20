"""Exercise the packaging policy without invoking the publishing action."""

import importlib.metadata
from pathlib import Path

import pytest

from tools.distribution import TARGETS, metadata, target, verify


def test_platforms() -> None:
    """Round-trip platform identifiers, without making host compatibility claims."""
    platforms = [
        "win_amd64",
        "macosx_11_0_arm64",
        "macosx_10_12_x86_64",
        "manylinux_2_17_x86_64.manylinux2014_x86_64",
        "musllinux_1_2_x86_64",
    ]
    assert {target(f"xsiar-0.8.0-cp311-abi3-{p}.whl", "0.8.0") for p in platforms} == TARGETS


@pytest.mark.parametrize(
    "filename",
    [
        "xsiar-0.8.1-cp311-abi3-win_amd64.whl",
        "xsiar-0.8.0-cp312-abi3-win_amd64.whl",
        "xsiar-0.8.0-cp311-abi3-win_amd64.macosx_11_0_arm64.whl",
        "xsiar-0.8.0-cp311-abi3-linux_x86_64.whl",
        "xsiar-0.8.0-cp311-abi3-win32.whl",
    ],
)
def test_wrong_product(filename: str) -> None:
    """Reject unexpected versions and targets before opening a package."""
    with pytest.raises(ValueError):
        target(filename, "0.8.0")


def test_metadata() -> None:
    """Require a matching PyPI description, without publishing the example."""
    dist = importlib.metadata.distribution("xsiar")
    raw = dist.read_text("METADATA").replace("\r\n", "\n").encode()
    metadata(raw, "0.8.0")
    for bad in (
        raw + b"extra",
        b"Version: 0.8.0\n" + raw,
        raw.replace(b"xsiar", b"other", 1),
        raw.replace(b"cryptography==", b"cryptography>=", 1),
        raw.replace(b"Requires-Python:", b"X-Requires-Python:", 1),
        b"Requires-Dist: additional==1.0\n" + raw,
        b"Provides-Extra: replacement\n" + raw,
    ):
        with pytest.raises(ValueError):
            metadata(bad, "0.8.0")


def test_missing_products(tmp_path: Path) -> None:
    """Reject empty and incomplete product sets without invoking an index."""
    for mode in ("wheel", "source", "release"):
        with pytest.raises(ValueError):
            verify(tmp_path, mode)


def test_target_inventory() -> None:
    """Enforce bounds on the target graph without excusing other locked packages."""
    from tools.target_review import EXCLUDED, REQUIRED, selected

    base = "\n".join(f"{name} v1.0" for name in sorted(REQUIRED))
    assert len(selected(base)) == len(REQUIRED)
    for extra in EXCLUDED:
        with pytest.raises(ValueError):
            selected(base + "\n" + extra + " v1.0")
    with pytest.raises(ValueError):
        selected("")


def test_publication_guard() -> None:
    """Keep the privileged job's byte comparison identical to the exercised CI step."""
    import yaml

    workflows = Path(".github/workflows")
    if not workflows.is_dir():
        pytest.skip("Release automation is only available in the full checkout")

    def guard(file: str, job: str) -> dict:
        """Extract the read-only assertion. No workflow code runs in this test."""
        jobs = yaml.safe_load((workflows / file).read_text(encoding="utf8"))["jobs"]
        steps = jobs[job]["steps"]
        [step] = [
            s
            for s in steps
            if s.get("name") == "Match every downloaded file to the reviewed checksums"
        ]
        return step

    publish = guard("release.yml", "publish")
    assert publish == guard("wheels.yml", "inventory")
    assert publish["working-directory"] == "dist"
    assert "sha256sum -- xsiar-* | cmp - ../SHA256SUMS" in publish["run"]
    assert "sha256sum --check --strict ../SHA256SUMS" in publish["run"]
