"""One error boundary for XSIAR. It does not mask platform side channels."""

from typing import NoReturn


class XsiarError(ValueError):
    """Generic input or authentication failure."""

    def __init__(self) -> None:
        """Avoid exposing key-specific diagnostics. Does not sanitize external logs."""
        super().__init__("XSIAR operation failed.")


def fail() -> NoReturn:
    """Hide the underlying cause from normal callers. Does not erase traceback memory."""
    raise XsiarError() from None


def require(ok: bool) -> None:
    """Enforce an invariant even under -O. Does not provide constant-time execution."""
    if not ok:
        fail()
