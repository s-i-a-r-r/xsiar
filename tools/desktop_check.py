"""Exercise the actual Qt window with disposable keys and files, without a physical device."""

from hashlib import sha256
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

    def click(*, demo: bool = False, success: bool = True) -> None:
        """Wait for UI completion. Never interact with a real user session."""
        (w.test_button if demo else w.go).click()
        deadline = monotonic() + 60
        while w.job is not None and monotonic() < deadline:
            QTest.qWait(30)
        assert w.job is None and ("failed" not in w.status.text()) == success, w.status.text()

    with (
        TemporaryDirectory() as d,
        patch.object(QInputDialog, "getText", return_value=("example software phrase", True)),
        patch.object(QMessageBox, "warning", return_value=QMessageBox.StandardButton.Ok),
    ):
        root = Path(d)
        click(demo=True)
        assert "Self-test passed" in w.status.text() and not list(root.iterdir())
        w.show_page(4)
        w.inputs["folder"].setText(d)
        for count in (2, 32, 3):
            w.holder_count.setValue(count)
            assert w.commands()[1].count("--member") == count
            assert all(w.choices[f"method{i}"].currentData() == "software" for i in range(count))
        click()
        assert (root / "owner.xsign").is_file()
        src = root / "sample"
        src.write_bytes(b"test" * 900)
        w.show_page(0)
        w.inputs["src"].setText(str(src))
        w.flags["factor"].setChecked(True)
        click()
        packet = root / "sample.xs3"
        assert packet.exists()
        w.show_page(2)
        w.inputs["src"].setText(str(packet))
        click()
        assert "ChaCha20-Poly1305" in w.status.text()
        assert w.rows["key"].isHidden()
        w.choices["verify"].setCurrentIndex(1)
        assert w.key_card.isHidden() and w.commands()[0][0] == "inspect"
        w.choices["verify"].setCurrentIndex(2)
        assert not w.rows["key"].isHidden()
        w.inputs["original"].setText(str(src))
        click()
        w.show_page(1)
        w.inputs["src"].setText(str(packet))
        with patch.object(QInputDialog, "getText", return_value=("wrong password", True)):
            click(success=False)
        assert not (root / "opened-sample").exists()
        click()
        assert (root / "opened-sample").read_bytes() == src.read_bytes()
        w.show_page(3)
        w.inputs["src"].setText(str(src))
        w.inputs["out"].setText(str(root / "migrated"))
        w.choices["migration"].setCurrentIndex(1)
        w.inputs["source_context"].setText("old data")
        assert "--source-context=old data" in w.commands()[0]
        w.choices["migration"].setCurrentIndex(0)
        assert "--source-context=old data" not in w.commands()[0]
        digest = root / "digest"
        digest.write_text(sha256(src.read_bytes()).hexdigest())
        w.inputs["digest"].setText(str(digest))
        click()
        assert (root / "migrated").is_file()
        w.show_page(5)
        click()
        assert len(w.inputs["generated"].text().split("-")) == 16
        assert w.secret_timer.isActive() and w.secret_timer.interval() == 60_000
        w.secret_timer.setInterval(20)
        click()
        QTest.qWait(80)
        assert not w.inputs["generated"].text()
        assert not w.inputs["generated"].isUndoAvailable()
        w.secret_timer.setInterval(60_000)
        w.choices["kind"].setCurrentIndex(1)
        w.flags["symbols"].setChecked(False)
        w.count.setValue(30)
        click()
        sample = w.inputs["generated"].text()
        assert len(sample) == 30 and sample.isalnum()
        w.flags["lower"].setChecked(False)
        w.flags["upper"].setChecked(False)
        click()
        assert not w.inputs["generated"].text()
        w.flags["lower"].setChecked(True)
        click()
        assert w.secret_timer.isActive()
        w.show_page(6)
        assert not w.secret_timer.isActive()
        w.inputs["src"].setText(str(src))
        click()
        assert len(w.status.text()) == 64
        w.close()

        def device(cid: bytes | None, salt: bytes) -> tuple[bytes, bytes, int]:
            """Return synthetic verified results to exercise only the desktop path."""
            return b"demo", sha256(salt).digest(), 5

        with (
            patch("xsiar.browser.browser_passkey", side_effect=device),
            patch(
                "xsiar.fido.fido_passkey",
                side_effect=lambda cid, salt, nfc=False: device(cid, salt),
            ),
        ):
            team = root / "mixed"
            team.mkdir()
            w = Window()
            w.show()
            w.show_page(4)
            w.inputs["folder"].setText(str(team))
            w.choices["suite"].setCurrentIndex(1)
            methods = ["software", "browser-bound", "fido2-bound"]
            for i, method in enumerate(methods):
                picker = w.choices[f"method{i}"]
                picker.setCurrentIndex(picker.findData(method))
            click()
            w.show_page(0)
            w.inputs["src"].setText(str(src))
            w.inputs["out"].setText(str(team / "packet"))
            click()
            assert (team / "packet").exists()
            w.close()
            w = Window()
            w.show()
            w.show_page(1)
            w.inputs["src"].setText(str(team / "packet"))
            w.inputs["trust"].setText(str(team / "owner.xverify"))
            w.set_list("key", [str(team / "team" / f"holder-{i:02d}.xsk") for i in (3, 2, 1)])
            w.choices["method"].setCurrentIndex(2)
            for combo, method in zip(w.unlock_choices, reversed(methods), strict=True):
                combo.setCurrentIndex(combo.findData(method))
            click()
            assert (team / "opened-packet").read_bytes() == src.read_bytes()
            w.show_page(6)
            w.choices["tool"].setCurrentIndex(1)
            w.inputs["descriptor"].setText(str(team / "team/holder-02.xsk"))
            click()
            assert w.status.text() == "Passkey matches."
            w.close()
    app.processEvents()
    print("Desktop creation, seal, verify, unseal, verified migration, password and digest passed.")


if __name__ == "__main__":
    main()
