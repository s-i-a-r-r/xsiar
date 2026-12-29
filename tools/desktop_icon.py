"""Wrap the project icon without an image conversion dependency."""

import struct


def wrap_icon(image: bytes, platform: str) -> bytes:
    """Preserve the PNG bytes in a Windows ICO or macOS ICNS entry."""
    header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">IIBB", 256, 256, 8, 6)
    if not image.startswith(header) or not image.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"):
        raise ValueError("Expected the complete 256px RGBA project icon")
    if platform == "win32":
        # Zero width and height in an ICO directory describe a 256px frame.
        return struct.pack("<HHHBBBBHHII", 0, 1, 1, 0, 0, 0, 0, 1, 32, len(image), 22) + image
    if platform == "darwin":
        return struct.pack(">4sI4sI", b"icns", len(image) + 16, b"ic08", len(image) + 8) + image
    raise ValueError("Unsupported desktop icon format")
