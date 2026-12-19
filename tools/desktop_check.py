"""Render every panel and run a real, offline desktop round-trip."""

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import Mock, patch

from PySide6.QtCore import QMimeData, QUrl
from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog

from xsiar.desktop import PAGES, Window


def main():
    app = QApplication([])
    app.setStyle("Fusion")
    win = Window()
    win.resize(1070, 760)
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
    win.group.button(2).click()
    win.action.setCurrentIndex(win.action.findData("migrate"))
    dict(win.controls)["--from"].setCurrentIndex(dict(win.controls)["--from"].findData("xsb"))
    win.resize(900, 610)
    for _ in range(5):  # Allow Qt to lay out new rows and update the scrollbar.
        app.processEvents()
    assert win.compact and win.scroll.horizontalScrollBar().maximum() == 0
    # Force real overflow on every platform, including compact Windows fonts.
    previous_height = win.scroll.maximumHeight()
    win.scroll.setMaximumHeight(180)
    for _ in range(5):
        app.processEvents()
    bar = win.scroll.verticalScrollBar()
    assert bar.maximum() > 0
    bar.setValue(0)
    last = win.controls[-1][1]
    viewport = win.scroll.viewport()
    assert last.mapTo(viewport, last.rect().bottomLeft()).y() >= viewport.height()
    win.scroll.ensureWidgetVisible(last)
    app.processEvents()
    assert bar.value() > 0
    assert viewport.rect().contains(last.mapTo(viewport, last.rect().topLeft()))
    assert viewport.rect().contains(last.mapTo(viewport, last.rect().bottomRight()))
    win.scroll.setMaximumHeight(previous_height)
    win.resize(1000, 705)
    with (
        TemporaryDirectory() as tmp,
        patch.object(
            QInputDialog, "getText", return_value=("sample desktop test phrase", True)
        ),
    ):
        win.group.button(0).click()
        assert win.command == "encrypt"
        win.show_page("Armour", "armour")
        src = Path(tmp) / "demo"
        first = src.with_suffix(".xsa")
        first.write_bytes(b"previous copy")
        packet = src.with_suffix(".1.xsa")
        dest = src.with_suffix(".new")
        src.write_bytes(os.urandom(1200000))
        fields = dict(win.controls)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(src), "")):
            win.pick(fields["Input file"], "open")
        field = fields["Input file"]
        event = Mock()
        mime = QMimeData()
        event.mimeData.return_value = mime
        for urls in [
            [QUrl("https://example.org")],
            [QUrl.fromLocalFile(tmp)],
            [QUrl.fromLocalFile(str(src))] * 2,
        ]:
            mime.setUrls(urls)
            field.dropEvent(event)
            assert field.text() == str(src)
        field.clear()
        mime.setUrls([QUrl.fromLocalFile(str(src))])
        field.dragEnterEvent(event)
        field.dropEvent(event)
        assert Path(field.text()) == src
        output = fields["New output"]
        assert output.text() == str(packet)
        assert not packet.exists()
        output.setText(str(dest))
        fields["Input file"].editingFinished.emit()
        assert output.text() == str(dest)
        output.clear()
        fields["Input file"].editingFinished.emit()
        assert output.text() == str(packet)
        fields["--context"].setText("archive 42")
        win.start.click()
        wait()
        assert first.read_bytes() == b"previous copy"
        assert win.compare.isVisible(), win.result.text()
        win.compare.click()
        assert win.command == "check"
        fields = dict(win.controls)
        assert fields["Input file"].text() == str(packet)
        assert fields["--original"].text() == str(src)
        assert fields["--context"].text() == "archive 42"
        assert not fields["--identity"].text()
        assert not win.compare.isVisible()
        win.start.click()
        wait()
        assert "Verified 1200000 bytes" in win.result.text(), win.result.text()
        assert "match the original" in win.result.text()
        win.action.setCurrentIndex(win.action.findData("unarmour"))
        fields = dict(win.controls)
        fields["Input file"].setText(str(packet))
        assert not fields["New output"].text()
        fields["New output"].setText(str(dest))
        fields["--context"].setText("archive 42")
        win.start.click()
        wait()
        assert src.read_bytes() == dest.read_bytes()
        win.group.button(list(PAGES).index("Utilities")).click()
        dict(win.controls)["Input file"].setText(str(src))
        win.start.click()
        wait()
        assert win.extra.toPlainText()
        dict(win.controls)["Input file"].clear()
        win.start.click()
        assert not win.extra.toPlainText() and not win.extra.isVisible()
        win.show_page("Passphrases")
        win.mode.setCurrentIndex(1)
        win.length.setValue(29)
        win.checks["symbols"].setChecked(False)
        win.start.click()
        wait()
        assert len(win.extra.toPlainText()) == 29 and win.extra.toPlainText().isalnum()
        win.mode.setCurrentIndex(0)
        assert not win.extra.toPlainText()
        win.words.setValue(10)
        win.sep.setCurrentIndex(2)
        win.start.click()
        wait()
        assert len(win.extra.toPlainText().split(".")) == 10
        for page in ["Armour", "Migration", "Recovery"]:
            win.show_page(page)
            assert win.command == "encrypt"
            dict(win.controls)["Input file"].setText(str(src))
            win.suggest()
            win.helper.click()
            fields = dict(win.controls)
            fields["New prefix"].setText(str(src) + page)
            win.start.click()
            wait()
            assert win.last_ok, win.result.text()
            win.compare.click()
            assert win.page == page
            assert dict(win.controls)["Input file"].text() == str(src)
            win.start.click()
            wait()
            assert win.last_ok, win.result.text()
            win.compare.click()
            fields = dict(win.controls)
            assert fields["Private key A"].text() == str(src) + page + "-A.key"
            for expected in ("BC", "AC", "AB"):
                win.helper.click()
                for slot, holder in zip("AB", expected, strict=True):
                    assert (
                        fields["Private key " + slot].text()
                        == str(src) + page + "-" + holder + ".key"
                    )
            for name, holder in zip("AB", "CB", strict=True):
                fields["Private key " + name].setText(str(src) + page + "-" + holder + ".key")
            win.start.click()
            wait()
            assert "match the original" in win.result.text(), win.result.text()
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
