"""Native desktop entry point. No credentials are accepted as process arguments."""

import os
import sys
import traceback
from pathlib import Path


def run() -> int:
    """Smoke-test only disposable data. Normal startup never handles diagnostic files."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf8")
    if sys.stdin is None:
        sys.stdin = open(os.devnull, encoding="utf8")
    from xsiar.gui import main

    if sys.argv[1:] != ["--smoke-test"]:
        return main()
    from PySide6.QtWidgets import QApplication

    from xsiar.cli import main as command
    from xsiar.gui import ICON, Window

    if not ICON.is_file() or not ICON.with_name("passkey.html").is_file():
        raise RuntimeError("Missing application resources")
    from license_check import check_text

    check_text((Path(sys._MEIPASS) / "LICENSE").read_bytes())
    app = QApplication([])
    window = Window()
    window.show()
    app.processEvents()
    window.close()
    return command(["demo"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--smoke-test"] and "XSIAR_TEST_LOG" in os.environ:
        with Path(os.environ["XSIAR_TEST_LOG"]).open("x", encoding="utf8") as log:
            try:
                status = run()
            except Exception:
                traceback.print_exc(file=log)
                status = 1
            log.write(f"Exit {status}\n")
        raise SystemExit(status)
    raise SystemExit(run())
