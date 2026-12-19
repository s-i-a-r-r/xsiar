"""Fixed suite identifiers. Unknown suites are never negotiated."""

from enum import IntEnum

from .errors import fail, require


class Suite(IntEnum):
    DEFAULT = 1
    CHACHA = 1
    AES256 = 2

    def wire(self) -> bytes:
        """Encode a suite without authenticating it."""
        return self.value.to_bytes(2, "big")

    @classmethod
    def read(cls, raw: bytes) -> "Suite":
        """Refuse unknown codes. Does not authenticate the sender."""
        require(len(raw) == 2)
        try:
            return cls(int.from_bytes(raw, "big"))
        except ValueError:
            fail()
