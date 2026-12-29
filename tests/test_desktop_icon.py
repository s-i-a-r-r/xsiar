"""Check both native icon containers without an image library."""

import struct
import unittest
from pathlib import Path

from tools.desktop_icon import wrap_icon


class DesktopIconTest(unittest.TestCase):
    def test_containers(self) -> None:
        image = Path("src/xsiar/icon.png").read_bytes()
        ico = wrap_icon(image, "win32")
        assert struct.unpack("<HHH", ico[:6]) == (0, 1, 1)
        assert struct.unpack("<BBBBHHII", ico[6:22]) == (0, 0, 0, 0, 1, 32, len(image), 22)
        assert ico[22:] == image
        mac = wrap_icon(image, "darwin")
        assert struct.unpack(">4sI4sI", mac[:16]) == (b"icns", len(mac), b"ic08", len(mac) - 8)
        assert mac[16:] == image

    def test_invalid_input(self) -> None:
        image = Path("src/xsiar/icon.png").read_bytes()
        with self.assertRaises(ValueError):
            wrap_icon(image, "linux")
        with self.assertRaises(ValueError):
            wrap_icon(image[:16], "darwin")
        with self.assertRaises(ValueError):
            wrap_icon(image[:16] + bytes(8) + image[24:], "win32")
