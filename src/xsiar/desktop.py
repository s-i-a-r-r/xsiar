"""Local Qt desktop. File actions use the same dispatch and parsers as the terminal."""

import base64
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
from queue import Queue

from PySide6.QtCore import Qt, QThread, Signal, Slot
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from . import XsiarError, __version__, box, cli, commands

# Entries are internal command names, user-facing labels, and typed fields.
IN = ("Input file", "open")
OUT = ("New output", "save")
PRE = ("New prefix", "save")
MODE = ("--protect", ["phrase", "both", "passkey"])
CIPHER = ("--cipher", ["chacha20", "aes256"])
CTX = ("--context", "text")
ID = ("--identity", "open")
SRC = ("--source-context", "text")
PAGES = {
    "Armour": (
        "Protect a file",
        "Keep the original format inside an authenticated outer layer.",
        [
            ("armour", "Add Armour", [IN, OUT, ("--to", "open"), CIPHER, CTX]),
            ("check", "Verify without saving", [IN, ID, ("--original", "open"), CTX]),
            ("unarmour", "Remove Armour", [IN, OUT, ID, CTX]),
        ],
    ),
    "Messages": (
        "Encrypt a message",
        "Clear the text box when you finish. Use a file to preserve exact bytes.",
        [
            ("text-seal", "Encrypt text", [CIPHER, CTX]),
            ("text-open", "Decrypt text", [CTX]),
            ("seal", "Encrypt a small file", [IN, OUT, ("--to", "open"), CIPHER, CTX]),
            ("unseal", "Open a small file", [IN, OUT, ID, CTX]),
        ],
    ),
    "Migration": (
        "Upgrade a copy",
        "Select the exact source format. XSIAR verifies each replacement in memory.",
        [
            (
                "migrate",
                "Migrate to XSB",
                [
                    IN,
                    OUT,
                    ("--from", list(commands.migration.SOURCES)),
                    ("--digest-file", "open"),
                    ("--old-identity", "open"),
                    ("--new-identity", "open"),
                    SRC,
                    CTX,
                    CIPHER,
                ],
            )
        ],
    ),
    "Keys": (
        "Manage credentials",
        "Private keys stay local. Share only the public file after checking its fingerprint.",
        [
            ("sign-keygen", "New signing key", [PRE, MODE]),
            ("sign", "Sign a file", [IN, ("Private .xskey", "open"), OUT]),
            (
                "verify-signature",
                "Verify signature",
                [IN, ("Trusted .xspub", "open"), ("Signature", "open")],
            ),
            ("hybrid-keygen", "New hybrid key", [PRE, MODE]),
            ("keygen", "New ML-KEM key", [PRE, MODE]),
            ("relock", "Change key protection", [IN, OUT, MODE]),
            ("fingerprint", "ML-KEM fingerprint", [IN]),
        ],
    ),
    "Recovery": (
        "Two of three",
        "Keep the three private keys and the three file parts separately.",
        [
            (
                "encrypt",
                "Split a file",
                [IN, PRE] + [(f"Public key {i}", "open") for i in "ABC"],
            ),
            (
                "verify",
                "Verify two parts",
                [(f"{t} {i}", "open") for t in ("Part", "Private key") for i in "AB"],
            ),
            (
                "decrypt",
                "Recover a file",
                [OUT] + [(f"{t} {i}", "open") for t in ("Part", "Private key") for i in "AB"],
            ),
            ("repair", "Rebuild missing part", [OUT, ("Part A", "open"), ("Part B", "open")]),
        ],
    ),
    "SSH": (
        "OpenSSH identities",
        "Ed25519 software keys. An export can be opened using its new password alone.",
        [
            ("ssh-keygen", "Create identity", [PRE, MODE]),
            ("ssh-import", "Import identity", [IN, PRE, MODE]),
            ("ssh-add", "Load for 5 minutes", [IN]),
            ("ssh-export", "Export protected copy", [IN, OUT]),
        ],
    ),
    "Vault": (
        "Encrypted records",
        "Store small XSB or XSA packets. The entry numbers and lengths remain visible.",
        [
            ("vault init", "New database", [OUT]),
            ("vault add", "Store a packet", [("Vault", "open"), IN]),
            ("vault list", "List entries", [IN]),
            ("vault get", "Export a packet", [IN, ("Entry ID", "number"), OUT]),
            ("vault backup", "Back up database", [IN, OUT]),
        ],
    ),
    "Utilities": (
        "Local utilities",
        "Generated secrets are visible here. Clear the window when finished.",
        [
            ("hash", "File digest", [IN, ("--algorithm", list(commands.HASHES))]),
            ("random", "Generate secret", []),
            ("system", "System details", []),
            ("demo", "Recovery demo", []),
        ],
    ),
    "Challenge": (
        "Treasure challenge",
        "Use a dedicated hybrid identity. Keep its private key out of the public kit.",
        [
            ("challenge", "Create public kit", [("Private .xhkey", "open"), PRE]),
            ("judge", "Check an answer", [("Kit prefix", "number")]),
        ],
    ),
}
LABELS = {
    "--identity": "Private key",
    "--to": "Recipient key",
    "--original": "Original file",
    "--digest-file": "Trusted digest",
    "--old-identity": "Old .key",
    "--new-identity": "New .key",
    "--from": "Input format",
    "--source-context": "Old context",
    "--context": "Context",
    "--protect": "Protection",
    "--cipher": "Cipher",
    "--algorithm": "Algorithm",
}
STYLE = """
QWidget{font-family:'Inter','Segoe UI','DejaVu Sans'; font-size:14px;color:#172d44;background:#f3f6fa}
QWidget#rail,QWidget#rail *{background:#10263a;color:#c4d9e5}
QLabel#logo{color:#63e2c9;font-size:26px;font-weight:800;letter-spacing:4px}
QWidget#rail QLabel#tag{font-size:11px;letter-spacing:1px;color:#9fc4c6;font-weight:bold}
QLabel#title{font-size:30px;font-weight:bold;color:#0f273a}
QLabel#hint{color:#486277;font-size:13px}
QLineEdit,QComboBox,QPlainTextEdit{background:white;border:1px solid #cbd8df;border-radius:6px;padding:9px;selection-background-color:#13786e}
QPushButton{border:1px solid #b8cbd5;border-radius:6px;background:white;padding:10px 16px;font-weight:600}
QPushButton:hover{border-color:#098273;color:#087168}
QPushButton#nav{padding:12px;text-align:left;border:0px;font-weight:500}
QWidget#rail QPushButton#nav:checked{background:#204657;color:#84f2dc;font-weight:bold}
QPushButton#start{background:#04776d;color:white;border:none;padding:13px 24px}
QPushButton#start:disabled{background:#647a87}
QLabel#result{background:#e0f3ee;color:#06675f;border-radius:7px;padding:13px}
"""


def _suggest_copy(source):
    """A preview only. The writer still uses exclusive creation."""
    if source and Path(source).is_file() and not Path(source).is_symlink():
        for i in range(100):
            candidate = source + (f".{i}" if i else "") + ".xsa"
            if not os.path.lexists(candidate):
                return candidate
    return ""


class Worker(QThread):
    asked = Signal(str)
    result = Signal(bool, str)

    def __init__(self, argv, content):
        super().__init__()
        self.argv = argv
        self.content = content
        self.answers = Queue()

    def ask(self, prompt):
        self.asked.emit(prompt)
        answer = self.answers.get()
        if answer is None:
            raise XsiarError("Cancelled.")
        return answer

    def run(self):
        token = cli._prompt.set(self.ask)
        try:
            name = self.argv[0]
            if name == "random":
                output = commands.password()
            elif name.startswith("text-"):
                opts = dict(i.split("=", 1) for i in self.argv[1:])
                context = opts.get("--context", "").encode()
                if name == "text-seal":
                    if len(self.content) > box.LIMIT:
                        raise XsiarError("Message too large. Use Armour for large files.")
                    output = base64.b64encode(
                        box.seal(
                            self.content.encode(),
                            cipher=opts["--cipher"],
                            context=context,
                            **cli._factors(1, "text", True),
                        )
                    ).decode()
                else:
                    if len(self.content) > 4 * ((box.MAX_PACKET + 2) // 3):
                        raise XsiarError("Message too large. Use Armour for large files.")
                    output = box.open_sealed(
                        base64.b64decode(self.content.strip(), validate=True),
                        context=context,
                        **cli._factors(1, "text"),
                    ).decode()
            else:
                stream = io.StringIO()
                with redirect_stdout(stream):
                    cli._run(cli._parser().parse_args(self.argv))
                output = stream.getvalue().strip() or "Completed."
            self.result.emit(True, output)
        except (XsiarError, OSError) as exc:
            self.result.emit(False, str(exc))
        except (SystemExit, Exception):
            self.result.emit(
                False, "Cannot finish. Check the input, supported format and credentials."
            )
        finally:
            cli._prompt.reset(token)
            self.content = ""


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("XSIAR")
        icon = QIcon(str(Path(__file__).with_name("icon.png")))
        self.setWindowIcon(icon)
        QApplication.setWindowIcon(icon)
        self.resize(1000, 705)
        self.setStyleSheet(STYLE)
        self.worker = None
        self.panel = QWidget()
        self.setCentralWidget(self.panel)
        layout = QHBoxLayout(self.panel)
        layout.setContentsMargins(0, 0, 0, 0)
        rail = QWidget()
        rail.setObjectName("rail")
        rail.setFixedWidth(220)
        layout.addWidget(rail)
        side = QVBoxLayout(rail)
        side.setContentsMargins(19, 28, 19, 22)
        side.setSpacing(5)

        def label(text, style):
            x = QLabel(text)
            x.setObjectName(style)
            x.setTextFormat(Qt.PlainText)
            return x

        brand = QHBoxLayout()
        mark = QLabel()
        mark.setAccessibleName("XSIAR")
        mark.setPixmap(icon.pixmap(42, 42))
        brand.addWidget(mark)
        brand.addWidget(label("XSIAR", "logo"))
        brand.addStretch()
        side.addLayout(brand)
        side.addSpacing(18)
        self.group = QButtonGroup(self)
        for index, name in enumerate(PAGES):
            button = QPushButton(f"{index + 1:02}     {name}")
            button.setObjectName("nav")
            button.setCheckable(True)
            button.clicked.connect(lambda _, k=name: self.show_page(k))
            side.addWidget(button)
            self.group.addButton(button, index)
        side.addStretch()
        side.addWidget(label("  LOCAL   /   " + __version__, "tag"))
        self.group.button(0).setChecked(True)
        body = QVBoxLayout()
        layout.addLayout(body, 1)
        body.setContentsMargins(36, 32, 36, 27)
        body.setSpacing(12)
        body.addWidget(label("FILE SECURITY", "tag"))
        self.title = label("", "title")
        self.hint = label("", "hint")
        self.hint.setWordWrap(True)
        for w in [self.title, self.hint]:
            body.addWidget(w)
        self.action = QComboBox()
        body.addWidget(self.action)
        self.action.currentIndexChanged.connect(self.form)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QScrollArea.NoFrame)
        form = QWidget()
        self.fields = QVBoxLayout(form)
        self.fields.setContentsMargins(0, 0, 0, 0)
        self.fields.setAlignment(Qt.AlignTop)
        self.scroll.setWidget(form)
        body.addWidget(self.scroll, 1)
        self.extra = QPlainTextEdit()
        self.extra.setMaximumHeight(180)
        self.extra.setUndoRedoEnabled(False)
        body.addWidget(self.extra)
        self.result = label("", "result")
        self.result.setWordWrap(True)
        body.addWidget(self.result)
        actions = QHBoxLayout()
        body.addLayout(actions)
        reset = QPushButton("Clear")
        reset.clicked.connect(self.form)
        actions.addWidget(reset)
        actions.addStretch()
        self.compare = QPushButton("Set up verification")
        self.compare.clicked.connect(self.prepare_check)
        actions.addWidget(self.compare)
        self.start = QPushButton()
        self.start.setObjectName("start")
        self.start.clicked.connect(self.begin)
        actions.addWidget(self.start)
        self.show_page("Armour")

    def show_page(self, name):
        title, hint, self.ops = PAGES[name]
        self.setWindowTitle("XSIAR  ·  " + name)
        self.title.setText(title)
        self.hint.setText(hint)
        self.action.clear()
        self.action.addItems([o[1] for o in self.ops])

    def form(self, *_):
        if self.action.currentIndex() < 0:
            return
        while self.fields.count():
            row = self.fields.takeAt(0).widget()
            row.hide()
            row.deleteLater()
        self.scroll.verticalScrollBar().setValue(0)
        self.extra.clear()
        self.command, title, fields = self.ops[self.action.currentIndex()]
        self.start.setText(title)
        self.extra.setVisible(self.command.startswith("text-"))
        self.extra.setReadOnly(False)
        self.extra.setPlaceholderText("Enter text or a Base64 XSIAR packet")
        self.compare.hide()
        self.suggestion = ""
        self.controls = []
        for name, kind in fields:
            row = QWidget()
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 0, 0, 0)
            label = QLabel(LABELS.get(name, name))
            label.setFixedWidth(130)
            layout.addWidget(label)
            if isinstance(kind, list):
                value = QComboBox()
                value.addItems(kind)
            else:
                value = QLineEdit()
                if name.startswith("--"):
                    value.setPlaceholderText("Optional")
                if name in ("--context", "--source-context"):
                    value.setMaxLength(65536)
                if name in ("--to", "--identity"):
                    value.setPlaceholderText(
                        (".xhpub" if name == "--to" else ".xhkey")
                        if self.command in ("armour", "check", "unarmour")
                        else (".pub" if name == "--to" else ".key")
                    )
                    value.setPlaceholderText(
                        value.placeholderText() + "   ·   Leave empty for passphrase"
                    )
            label.setBuddy(value)
            value.setAccessibleName(label.text())
            if self.command == "armour":
                if name == IN[0]:
                    value.setPlaceholderText("Choose one file to protect")
                    value.editingFinished.connect(self.suggest)
                elif name == OUT[0]:
                    value.setPlaceholderText("Suggested after you choose a file")
                elif name == "--context":
                    value.setPlaceholderText(
                        "Optional  ·  Keep the same text to open this file"
                    )
                signal = (
                    value.currentTextChanged
                    if isinstance(value, QComboBox)
                    else value.textChanged
                )
                signal.connect(self.compare.hide)
            self.controls.append((name, value))
            layout.addWidget(value, 1)
            if kind in ("open", "save"):
                pick = QPushButton("Browse")
                pick.setAccessibleName("Browse for " + label.text())
                pick.clicked.connect(lambda _, v=value, k=kind: self.pick(v, k))
                layout.addWidget(pick)
            self.fields.addWidget(row)
        self.scroll.setVisible(bool(fields))
        self.result.setStyleSheet("")
        if self.command in ("armour", "check", "unarmour"):
            self.hint.setText(
                {
                    "armour": "Choose a file, then review the suggested name. You can change the folder or filename.",
                    "check": "Authenticate the entire copy in memory. Choose the original file to compare its contents.",
                    "unarmour": "Choose a new destination in a private folder. The restored file may contain sensitive data.",
                }[self.command]
            )
        self.result.setText(
            "Leave Recipient key empty to use a passphrase of at least 15 characters."
            if self.command == "armour"
            else "Ready."
        )

    def suggest(self):
        if self.command != "armour":
            return
        fields = dict(self.controls)
        target = fields[OUT[0]]
        if target.text() and target.text() != self.suggestion:
            return
        self.suggestion = _suggest_copy(fields[IN[0]].text())
        target.setText(self.suggestion)

    def prepare_check(self):
        fields = dict(self.controls)
        copy = fields[OUT[0]].text()
        original = fields[IN[0]].text()
        context = fields["--context"].text()
        hybrid = bool(fields["--to"].text())
        self.action.setCurrentIndex(
            next(i for i, op in enumerate(self.ops) if op[0] == "check")
        )
        fields = dict(self.controls)
        fields[IN[0]].setText(copy)
        fields["--original"].setText(original)
        fields["--context"].setText(context)
        self.result.setText(
            "Select the matching private .xhkey file, then verify."
            if hybrid
            else "Click Verify without saving and enter your passphrase again."
        )

    def pick(self, value, kind):
        path, _ = (
            QFileDialog.getOpenFileName if kind == "open" else QFileDialog.getSaveFileName
        )(self)
        if path:
            value.setText(path)
            if self.command == "armour" and value is self.controls[0][1]:
                self.suggest()

    def begin(self):
        if self.worker and self.worker.isRunning():
            return
        self.compare.hide()
        if self.extra.isReadOnly():
            self.extra.clear()
            self.extra.hide()
        args = self.command.split()
        for name, v in self.controls:
            data = v.currentText() if isinstance(v, QComboBox) else v.text()
            if name.startswith("--"):
                if data:
                    args.append(name + "=" + data)
            elif not data or data.startswith("-"):
                self.done(False, "Use a complete path or entry number for " + name + ".")
                return
            else:
                args.append(data)
        self.worker = Worker(args, self.extra.toPlainText())
        self.worker.asked.connect(self.prompt)
        self.worker.result.connect(self.done)
        self.worker.finished.connect(self.ready)
        self.panel.setEnabled(False)
        self.result.setStyleSheet("")
        self.result.setText("Working locally. Complete any verification prompts.")
        self.worker.start()

    @Slot()
    def ready(self):
        self.panel.setEnabled(True)

    @Slot(str)
    def prompt(self, msg):
        answer, ok = QInputDialog.getText(self, "Private verification", msg, QLineEdit.Password)
        self.worker.answers.put(answer if ok else None)

    @Slot(bool, str)
    def done(self, ok, text):
        if ok and (
            self.command.startswith("text-") or self.command in ("random", "vault list", "hash")
        ):
            self.extra.show()
            self.extra.setPlainText(text)
            self.extra.setReadOnly(self.command in ("random", "vault list", "hash"))
            text = "Completed. Clear this view when finished."
        if ok and self.command == "armour":
            self.compare.show()
            text = text.split(". ", 1)[0] + ". Compare the encrypted copy with your original."
        if ok and self.command == "check" and dict(self.controls)["--original"].text():
            text += " The contents match the original."
        self.result.setStyleSheet("" if ok else "background:#ffe9db;color:#86340a")
        self.result.setText(text[:600])

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            event.ignore()
        else:
            event.accept()


def launch():
    app = QApplication([])
    app.setStyle("Fusion")
    win = Window()
    win.show()
    return app.exec()
