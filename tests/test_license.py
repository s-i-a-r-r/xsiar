"""License checks are independent of the audit and release policy."""

from pathlib import Path

import pytest

from tools.license_check import check_metadata, check_repo, check_text


def test_license_text() -> None:
    """Exercise both OS line endings and reject truncated text."""
    assert check_repo(Path.cwd()) == "0.8.0"
    data = Path("LICENSE").read_bytes().replace(b"\r\n", b"\n")
    check_text(data.replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError):
        check_text(data[:-20])


def test_license_metadata() -> None:
    """Refuse missing, contradictory or duplicate package declarations."""
    header = b"License-Expression: Apache-2.0\nLicense-File: LICENSE\n"
    check_metadata(header)
    for bad in (
        header.replace(b"Apache-2.0", b"MIT"),
        header.splitlines()[0],
        header + header,
        b"License: MIT\n" + header,
        b"",
    ):
        with pytest.raises(ValueError):
            check_metadata(bad)
