"""Short-lived storage for application-owned secrets. External copies are out of scope."""

from collections.abc import Iterator
from contextlib import contextmanager

from .errors import require


class _Secret(bytearray):
    """Redact ordinary diagnostics. A caller with access can still read the buffer."""

    def __repr__(self) -> str:
        """Hide contents in containers. This cannot prevent explicit serialization."""
        return "<redacted>"

    __str__ = __repr__


class Buffers:
    """Allocate fixed-size working buffers. Only use inside the temporary scope."""

    def __init__(self) -> None:
        """Start a private scope. No caller storage is adopted or cleared."""
        self._owned: list[bytearray] = []
        self._closed = False

    def new(self, length: int) -> bytearray:
        """Register before writing. Resizing would leave old allocations outside our control."""
        require(not self._closed and 0 < length <= 16384)
        buf = _Secret(length)
        self._owned.append(buf)
        return buf

    def clear(self) -> None:
        """Overwrite in place, including active views. Cannot clear immutable copies."""
        self._closed = True
        for buf in reversed(self._owned):
            buf[:] = bytes(len(buf))
        self._owned.clear()


@contextmanager
def temporary() -> Iterator[Buffers]:
    """Clean up on return and exception. Process termination may interrupt cleanup."""
    buffers = Buffers()
    try:
        yield buffers
    finally:
        buffers.clear()


def check_cleanup() -> None:
    """Exercise a live view of a disposable buffer. This is not a whole-memory scan."""
    with temporary() as buffers:
        view = memoryview(buffers.new(32))
        view[:] = b"\xa5" * len(view)
    require(not any(view))
