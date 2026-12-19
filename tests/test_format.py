import pytest

from xsiar.errors import XsiarError
from xsiar.format import MAGIC, parse


def test_bounds():
    packet = (
        MAGIC
        + b"\0\1\0\2"
        + bytes(44 + 1632)
        + b"x"
        + bytes(1631 + 32)
        + (16).to_bytes(8, "big")
        + bytes(18)
    )
    assert parse(packet)[0].info.recipient_count == 2
    for bad in (packet[:-1], packet + b"!", packet[:9] + b"\xff" + packet[10:], bytes(20)):
        with pytest.raises(XsiarError):
            parse(bad)
