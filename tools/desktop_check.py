"""Exercise the actual Qt window with disposable keys and files, without a physical device."""

from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QInputDialog, QMessageBox

from xsiar.gui import Window


def main() -> None:
    """Test the desktop event loop and file roundtrip. No capture of real credentials."""
    app = QApplication([])
    w = Window()
    w.show()

    def click() -> None:
        """Wait for UI completion. Never interact with a real user session."""
        w.go.click()
        deadline = monotonic() + 60
        while w.job is not None and monotonic() < deadline:
            QTest.qWait(30)
        assert w.job is None and "failed" not in w.status.text(), w.status.text()

    with (
        TemporaryDirectory() as d,
        patch.object(QInputDialog, "getText", return_value=("example software phrase", True)),
        patch.object(QMessageBox, "warning", return_value=QMessageBox.StandardButton.Ok),
    ):
        root = Path(d)
        w.show_page(4)
        w.inputs["folder"].setText(d)
        for i in range(3):
            w.choices[f"method{i}"].setCurrentIndex(2)
        click()
        assert (root / "owner.xsign").is_file()
        src = root / "sample"
        src.write_bytes(b"test" * 900)
        w.show_page(0)
        w.inputs["src"].setText(str(src))
        click()
        packet = root / "sample.xs3"
        assert packet.exists()
        w.show_page(2)
        w.inputs["src"].setText(str(packet))
        click()
        w.show_page(1)
        w.inputs["src"].setText(str(packet))
        click()
        assert (root / "opened-sample").read_bytes() == src.read_bytes()
        w.show_page(3)
        w.inputs["src"].setText(str(src))
        w.inputs["out"].setText(str(root / "migrated"))
        click()
        assert (root / "migrated").is_file()
        w.show_page(5)
        click()
        assert len(w.inputs["generated"].text().split("-")) == 16
        w.show_page(6)
        w.inputs["src"].setText(str(src))
        click()
        assert len(w.status.text()) == 64
        w.close()
    app.processEvents()
    print("Desktop creation, seal, verify, unseal, verified migration, password and digest passed.")


if __name__ == "__main__":
    main()
