"""Harness tests only. No claim of physical authenticator coverage."""

from hashlib import sha256

import pytest

from tools.passkey_device import exercise
from xsiar import XsiarError


@pytest.mark.parametrize("fault", ["none", "backup", "different", "cancel", "missing_uv"])
def test_interactive_check(fault: str) -> None:
    """Require two distinct requests and reject changed authorization."""
    requests = []

    def fixture(cid: bytes | None, salt: bytes) -> tuple[bytes, bytes, int]:
        """Simulate authenticator replies only within this test."""
        requests.append(cid)
        if cid is not None:
            if fault == "cancel":
                raise XsiarError()
            if fault == "different":
                salt += b"x"
        return b"fixture", sha256(salt).digest(), {"backup": 13, "missing_uv": 1}.get(fault, 5)

    if fault == "none":
        exercise(fixture)
        assert requests == [None, b"fixture"]
    else:
        with pytest.raises(XsiarError):
            exercise(fixture)
