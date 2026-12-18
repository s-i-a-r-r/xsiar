"""Render every panel and run a real, offline desktop round-trip."""

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch

from PySide6.QtWidgets import QApplication, QInputDialog

from xsiar.desktop import PAGES, Window


def main():
    app = QApplication([])
    app.setStyle("Fusion")
    win = Window()
    win.show()
    assert not win.windowIcon().pixmap(32, 32).isNull()
    assert not app.windowIcon().isNull()

    def wait():
        end = monotonic() + 30
        while not win.panel.isEnabled():
            app.processEvents()
            if monotonic() > end:
                raise TimeoutError
            sleep(0.005)
        app.processEvents()

    app.processEvents()
    if "--image" in sys.argv:
        assert win.grab().save("docs/images/desktop.png")
    total = 0
    for i, name in enumerate(PAGES):
        win.group.button(i).click()
        for j in range(len(PAGES[name][2])):
            win.action.setCurrentIndex(j)
            app.processEvents()
            assert win.command == PAGES[name][2][j][0]
            total += 1
    with (
        TemporaryDirectory() as tmp,
        patch.object(
            QInputDialog, "getText", return_value=("sample desktop test phrase", True)
        ),
    ):
        win.group.button(0).click()
        src = Path(tmp) / "demo"
        packet = src.with_suffix(".xsa")
        dest = src.with_suffix(".new")
        src.write_bytes(os.urandom(1200000))
        for index, paths in [(0, [src, packet]), (1, [packet]), (2, [packet, dest])]:
            win.action.setCurrentIndex(index)
            for (_, v), value in zip(win.controls[: len(paths)], paths, strict=True):
                v.setText(str(value))
            win.start.click()
            wait()
            assert "bytes" in win.result.text(), win.result.text()
        assert src.read_bytes() == dest.read_bytes()
        win.group.button(1).click()
        win.extra.setPlainText("Test message")
        win.start.click()
        wait()
        token = win.extra.toPlainText()
        assert token != "Test message"
        win.action.setCurrentIndex(1)
        win.extra.setPlainText(token)
        win.start.click()
        wait()
        assert win.extra.toPlainText() == "Test message"
    print(total, "forms rendered. Desktop file and text round-trips passed.")
    win.close()


if __name__ == "__main__":
    main()
