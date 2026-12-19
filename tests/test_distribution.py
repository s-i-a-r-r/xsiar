"""Exercise the packaging policy without invoking the publishing action."""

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
    raw = b"Name: xsiar\nVersion: 0.8.0\n\n" + Path("PYPI.md").read_bytes()
    metadata(raw, "0.8.0")
    for bad in (raw + b"extra", b"Version: 0.8.0\n" + raw, raw.replace(b"xsiar", b"other", 1)):
        with pytest.raises(ValueError):
            metadata(bad, "0.8.0")


def test_missing_products(tmp_path: Path) -> None:
    """Reject empty and incomplete product sets without invoking an index."""
    for mode in ("wheel", "source", "release"):
        with pytest.raises(ValueError):
            verify(tmp_path, mode)
