"""Native desktop entry point. No credentials are accepted as process arguments."""

import sys

from xsiar.gui import main

if __name__ == "__main__":
    if sys.argv[1:] == ["--smoke-test"]:
        from PySide6.QtWidgets import QApplication

        from xsiar.cli import main as command
        from xsiar.gui import Window

        app = QApplication([])
        window = Window()
        window.show()
        app.processEvents()
        window.close()
        if command(["demo"]) != 0:
            raise SystemExit(1)
    else:
        raise SystemExit(main())
