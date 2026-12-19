"""Local Qt desktop. File actions use the same dispatch and parsers as the terminal."""

import base64
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
from queue import Queue

from PySide6.QtCore import QSize, Qt, QThread, Signal, Slot
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from . import XsiarError, __version__, box, cli, commands, generator

# Entries are internal command names, user-facing labels, and typed fields.
IN = ("Input file", "open")
OUT = ("New output", "save")
PRE = ("New prefix", "save")
MODE = ("--protect", ["phrase", "both", "passkey"])
CIPHER = ("--cipher", ["chacha20", "aes256"])
CTX = ("--context", "text")
ID = ("--identity", "open")
SRC = ("--source-context", "text")
SPLIT_FIELDS = [IN, PRE] + [(f"Public key {i}", "open") for i in "ABC"]
PAGES = {
    "Armour": (
        "File protection",
        "Keep the original format inside an authenticated outer layer.",
        [
            ("encrypt", "XCQE   ·   Three-formula encryption", SPLIT_FIELDS),
            (
                "armour",
                "Armour   ·   One encrypted file",
                [IN, OUT, ("--to", "open"), CIPHER, CTX],
            ),
            (
                "check",
                "Armour   ·   Verify an .xsa file",
                [IN, ID, ("--original", "open"), CTX],
            ),
            ("unarmour", "Armour   ·   Restore an .xsa file", [IN, OUT, ID, CTX]),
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
        "Migrate existing data",
        "Select the exact source format. XSIAR verifies each replacement in memory.",
        [
            ("encrypt", "XCQE   ·   Protect any exported key or token", SPLIT_FIELDS),
            (
                "backup",
                "Migrate any key or token file",
                [IN, OUT, ID, ("--digest-file", "open"), CIPHER, CTX],
            ),
            ("import-ssh", "Import an OpenSSH Ed25519 identity", [IN, PRE, MODE]),
            (
                "migrate",
                "Migrate to XSB",
                [
                    ("--from", list(commands.migration.SOURCES)),
                    IN,
                    OUT,
                    ("--digest-file", "open"),
                    ("--old-identity", "open"),
                    ("--new-identity", "open"),
                    SRC,
                    CTX,
                    CIPHER,
                ],
            ),
        ],
    ),
    "Keys": (
        "Key pairs",
        "Private keys stay local. Share only the public file after checking its fingerprint.",
        [
            ("hybrid-keygen", "File encryption   ·   X-Wing", [PRE, MODE]),
            (
                "recovery-keygen",
                "Three recovery pairs   ·   ML-KEM-1024",
                [PRE] + [(f"--protect-{k}", MODE[1]) for k in "abc"],
            ),
            ("sign-keygen", "Digital signatures   ·   ML-DSA-87", [PRE, MODE]),
            ("sign", "Sign a file", [IN, ("Private .xskey", "open"), OUT]),
            (
                "verify-signature",
                "Verify signature",
                [IN, ("Trusted .xspub", "open"), ("Signature", "open")],
            ),
            ("keygen", "Single recovery pair   ·   ML-KEM-1024", [PRE, MODE]),
            ("relock", "Change key protection", [IN, OUT, MODE]),
            ("fingerprint", "ML-KEM fingerprint", [IN]),
        ],
    ),
    "Recovery": (
        "Split & recover",
        "Keep the three private keys and the three file parts separately.",
        [
            (
                "encrypt",
                "Split a file",
                SPLIT_FIELDS,
            ),
            (
                "verify",
                "Verify two parts",
                [(f"{t} {i}", "open") for t in ("Part", "Private key") for i in "AB"]
                + [("--original", "open")],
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
            ("system", "System details", []),
            ("demo", "Recovery demo", []),
        ],
    ),
    "Passphrases": (
        "Passphrase generator",
        "Choose a length, generate locally and store the result in your password manager.",
        [("random", "Generate", [])],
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
    "--to": "Recipient",
    "--original": "Original file",
    "--digest-file": "Trusted digest",
    "--old-identity": "Old .key",
    "--new-identity": "New .key",
    "--from": "Source format",
    "--source-context": "Old context",
    "--context": "Context",
    "--protect": "Protection",
    **{f"--protect-{c.lower()}": f"Holder {c}" for c in "ABC"},
    "--cipher": "Cipher",
    "--algorithm": "Algorithm",
}
STYLE = """
QWidget {font-family:"Segoe UI","Inter","DejaVu Sans"; font-size:14px; color:#19304a}
QWidget#panel {background:#f2f6fa}
QWidget#rail {background:#10253a}
QLabel#logo {color:#efffff; font-weight:800; font-size:24px; letter-spacing:3px}
QLabel#section {color:#83a5bf; font-size:11px; font-weight:700; letter-spacing:1.7px;padding:8px 0 4px 12px}
QLabel#version {color:#90b6c8;font-size:12px;padding:8px}
QLabel#title {font-size:29px; font-weight:700; color:#10263d}
QLabel#badge {background:#dcf4eb; color:#056555; padding:6px 12px;border-radius:12px;font-weight:600;font-size:12px}
QLabel#hint {color:#425d74; font-size:14px}
QLabel#note {background:#f1f7f7;color:#305e62; border-radius:8px; padding:14px; font-size:13px}
QLabel#field {color:#354f65; font-weight:600; font-size:13px}
QWidget#card {background:white;border:1px solid #dbe4ed; border-radius:14px}
QScrollArea, QWidget#sheet {border:0; background:white}
QScrollBar:vertical {width:10px;background:#eff4f8;border-radius:5px}
QScrollBar::handle:vertical {background:#a2bac9;min-height:24px;border-radius:5px}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {height:0px}
QLineEdit,QComboBox,QSpinBox,QPlainTextEdit {border:1px solid #c8d6e3; border-radius:7px; padding:10px;background:#fbfdff;selection-background-color:#05766a}
QLineEdit:focus,QComboBox:focus,QSpinBox:focus,QPlainTextEdit:focus {border-color:#008577;background:white}
QComboBox#action {font-weight:600;color:#12375a;background:#edf5fb; border:1px solid #d5e5f1;padding:12px}

QComboBox::drop-down {width:28px; border:0px}
QComboBox QAbstractItemView {background:white;selection-background-color:#dcf3f1;selection-color:#075d59}
QPushButton {border:1px solid #c6d6e1;border-radius:8px;padding:10px 16px;background:#fff;color:#234761;font-weight:600}
QPushButton:hover {background:#e6f6f3;border-color:#0b897c;color:#00675d}
QPushButton#nav {text-align:left;font-weight:500;padding:7px 12px;color:#c5d6e9;border:0;background:transparent}
QPushButton#nav:hover {background:#183951}
QPushButton#nav:checked {background:#1e4657;color:#86f0d6;font-weight:bold}
QPushButton#start {background:#007a6d;color:white;padding:13px 25px;border:0}
QPushButton#start:hover {background:#005f55}
QPushButton#start:disabled {background:#658691}
QPushButton#helper {color:#00685e;background:#e7f6f2;border:1px solid #c1e8de;padding:8px 12px}
QLabel#result {color:#254f6a;background:#e2edf7;border-radius:9px;padding:12px;font-size:13px}
QProgressBar {border:none;background:#e4ecf2;max-height:4px}
QProgressBar::chunk {background:#008577}
"""
NAV = {
    "Armour": ("Files", "M5 3h9l5 5v13H5Z M14 3v6h5 M9 14h6 M9 17h4"),
    "Messages": ("Messages", "M3 4h18v13H9l-6 4Z M7 9h10 M7 13h6"),
    "Migration": ("Migration", "M4 7h16l-4-4 M20 17H4l4 4 M20 7l-4 4 M4 17l4-4"),
    "Keys": ("Keys", "M14 14a6 6 0 1 0-4-4l-7 7v4h4v-3h3Z M16 8h.1"),
    "Recovery": ("Recovery", "M12 3v6 M5 14V9h14v5 M2 15h6v6H2Z M16 15h6v6h-6Z M9 3h6v3H9Z"),
    "SSH": ("SSH identities", "M3 4h18v16H3Z M7 9l3 3-3 3 M13 15h4"),
    "Vault": ("Vault", "M3 3h18v18H3Z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0 M18 9v6"),
    "Utilities": ("Utilities", "M5 3v18 M12 3v18 M19 3v18 M2 8h6 M9 16h6 M16 6h6"),
    "Passphrases": ("Passphrases", "M4 10h16v11H4Z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3"),
    "Challenge": ("Challenge", "M12 2l9 5v10l-9 5-9-5V7Z M3 7l9 5 9-5 M12 12v10"),
}


def nav_icon(key):
    path = NAV[key][1]
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="#94ded7" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    pix = QPixmap()
    pix.loadFromData(svg.encode(), "SVG")
    return QIcon(pix)


CHOICES = {
    "chacha20": "ChaCha20-Poly1305   ·   symmetric",
    "aes256": "AES-256-GCM   ·   symmetric",
    "phrase": "Passphrase",
    "both": "Passphrase + device passkey",
    "passkey": "Device passkey",
    "rsa-oaep-sha256": "RSA-OAEP   ·   SHA-256",
    "verified-export": "Trusted plaintext export",
    "fernet": "Fernet token",
    "xsb": "XSIAR message (.xsb)",
    "aes-gcm": "AES-GCM",
    "aes-ccm": "AES-CCM",
    "aes-gcm-siv": "AES-GCM-SIV",
    "chacha20-poly1305": "ChaCha20-Poly1305",
}
GUIDE = {
    "armour": "Encrypt a copy and keep your original. Choose a passphrase or a recipient’s public key.",
    "check": "Check the complete encrypted file. Add the original to confirm an exact match.",
    "unarmour": "Restore to a new file. Use the original passphrase or the matching private .xhkey.",
    "backup": "Choose any exported key or token file. XSIAR preserves the exact bytes and verifies the encrypted copy before saving. No format selection needed.",
    "import-ssh": "Choose your private id_ed25519 file. Enter its old password when asked, then protect the new .xssh. Compare the new .pub with your existing public key.",
    "ssh-import": "Choose the private OpenSSH Ed25519 file, not the .pub. XSIAR saves a protected copy and the corresponding public key.",
    "encrypt": "A, B and C are three key holders. Encrypt with their public keys. Restore with any two of the three parts and any two private keys from this set.",
    "verify": "Choose any two distinct parts and two different private .key files from the same set. Their letters do not have to match the part numbers.",
    "decrypt": "Pick two different numbered parts and any two private .key files from their set. Restore to a new filename.",
    "repair": "Choose any two intact parts. Save the missing third part under a new name, then verify it with two keys.",
    "hybrid-keygen": "Choose a folder and base name such as Alex. Share Alex.xhpub for encryption. Keep Alex.xhkey private for opening files.",
    "recovery-keygen": "Choose a name and protection for each holder. XSIAR guides you through A, B and C in order. Any two holders can recover a file.",
    "keygen": "Create one ML-KEM-1024 pair for a recovery holder or small messages. For a complete set, choose Three recovery pairs.",
    "sign-keygen": "Share the .xspub to verify signatures and keep the .xskey private. For encrypting a file, choose File encryption instead.",
    "seal": "Encrypt up to 16 MiB as an XSB message. For larger files, choose Files.",
    "random": "Choose a word count or character length. Generation happens on this device. Save the result before leaving this page.",
}


def label(text, style):
    item = QLabel(text)
    item.setObjectName(style)
    item.setTextFormat(Qt.PlainText)
    return item


def field_text(v):
    return v.currentData() if isinstance(v, QComboBox) else v.text()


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
    progress = Signal(str)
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
        status = cli._progress.set(self.progress.emit)
        try:
            name = self.argv[0]
            if name == "random":
                output = commands.password(**self.content)
            elif name.startswith("text-"):
                opts = dict(i.split("=", 1) for i in self.argv[1:])
                context = opts.get("--context", "").encode()
                if name == "text-seal":
                    if len(self.content) > box.LIMIT:
                        raise XsiarError(
                            "Message too large. Use File protection for large files."
                        )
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
                        raise XsiarError(
                            "Message too large. Use File protection for large files."
                        )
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
            cli._progress.reset(status)
            cli._prompt.reset(token)
            self.content = ""


class Choice(QComboBox):
    """Keep a visible dropdown indicator on Qt styles that omit the default arrow."""

    def paintEvent(self, event):
        super().paintEvent(event)
        from PySide6.QtGui import QColor, QPainter, QPen

        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(QPen(QColor("#40627b"), 1.7))
        x, y = self.width() - 17, self.height() // 2
        painter.drawLine(x - 4, y - 2, x, y + 2)
        painter.drawLine(x, y + 2, x + 4, y - 2)
        painter.end()


class FileInput(QLineEdit):
    """Take one local path only. Dropping a file never starts a task."""

    @staticmethod
    def dropped_path(event):
        urls = event.mimeData().urls()
        if len(urls) != 1 or not urls[0].isLocalFile() or urls[0].host():
            return ""
        path = urls[0].toLocalFile()
        if path.startswith(("//", "\\\\")):
            return ""
        return str(Path(path)) if Path(path).is_file() else ""

    def dragEnterEvent(self, event):
        if self.dropped_path(event):
            event.setDropAction(Qt.CopyAction)
            event.accept()
        else:
            event.ignore()

    def dragMoveEvent(self, event):
        self.dragEnterEvent(event)

    def dropEvent(self, event):
        path = self.dropped_path(event)
        if path:
            self.setText(path)
            self.editingFinished.emit()
            event.setDropAction(Qt.CopyAction)
            event.accept()
        else:
            event.ignore()


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        icon = QIcon(str(Path(__file__).with_name("icon.png")))
        self.setWindowIcon(icon)
        QApplication.setWindowIcon(icon)
        screen = QApplication.primaryScreen().availableGeometry()
        self.resize(min(1070, screen.width() - 32), min(760, screen.height() - 52))
        self.setStyleSheet(STYLE)
        self.worker = None
        self.back = None
        self.panel = QWidget(objectName="panel")
        self.setCentralWidget(self.panel)
        layout = QHBoxLayout(self.panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        rail = QWidget(objectName="rail")
        rail.setFixedWidth(214)
        layout.addWidget(rail)
        side = QVBoxLayout(rail)
        side.setContentsMargins(15, 22, 15, 15)
        side.setSpacing(4)
        brand = QHBoxLayout()
        brand.setContentsMargins(9, 0, 0, 12)
        mark = QLabel()
        mark.setPixmap(icon.pixmap(40, 40))
        brand.addWidget(mark)
        brand.addSpacing(7)
        brand.addWidget(label("XSIAR", "logo"))
        brand.addStretch()
        side.addLayout(brand)
        self.group = QButtonGroup(self)
        for section, items in [
            ("PROTECT", ["Armour", "Messages", "Migration", "Recovery"]),
            ("ACCESS", ["Keys", "Passphrases", "SSH"]),
            ("MORE", ["Vault", "Utilities", "Challenge"]),
        ]:
            side.addWidget(label(section, "section"))
            for name in items:
                button = QPushButton(nav_icon(name), "  " + NAV[name][0], objectName="nav")
                button.setIconSize(QSize(19, 19))
                button.setCheckable(True)
                button.clicked.connect(lambda _, n=name: self.show_page(n))
                side.addWidget(button)
                self.group.addButton(button, list(PAGES).index(name))
        side.addStretch()
        side.addWidget(label("XSIAR   /   " + __version__, "version"))
        body = QVBoxLayout()
        layout.addLayout(body, 1)
        body.setContentsMargins(32, 26, 32, 24)
        body.setSpacing(14)
        head = QHBoxLayout()
        self.title = label("", "title")
        head.addWidget(self.title)
        head.addStretch()
        head.addWidget(label("●   On this device", "badge"))
        body.addLayout(head)
        self.hint = label("", "hint")
        self.hint.setWordWrap(True)
        body.addWidget(self.hint)
        card = QWidget(objectName="card")
        body.addWidget(card, 1)
        inside = QVBoxLayout(card)
        inside.setContentsMargins(20, 18, 20, 16)
        inside.setSpacing(12)
        top = QHBoxLayout()
        self.action = Choice(objectName="action")
        self.action.setAccessibleName("Action")
        self.action.setMinimumContentsLength(10)
        self.action.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        top.addWidget(self.action, 1)
        self.helper = QPushButton(objectName="helper")
        self.helper.clicked.connect(self.create_keys)
        top.addWidget(self.helper)
        inside.addLayout(top)
        self.action.currentIndexChanged.connect(self.form)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QScrollArea.NoFrame)
        inside.addWidget(self.scroll, 1)
        self.extra = QPlainTextEdit()
        self.extra.setMaximumHeight(180)
        self.extra.setMinimumHeight(74)
        self.extra.setUndoRedoEnabled(False)
        self.extra.setAccessibleName("Message or result")
        inside.addWidget(self.extra)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        body.addWidget(self.progress)
        self.result = label("", "result")
        self.result.setWordWrap(True)
        self.result.setTextInteractionFlags(Qt.TextSelectableByMouse)
        body.addWidget(self.result)
        buttons = QHBoxLayout()
        body.addLayout(buttons)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.form)
        buttons.addWidget(clear)
        buttons.addStretch()
        self.compare = QPushButton("Set up verification")
        self.compare.clicked.connect(self.prepare_check)
        buttons.addWidget(self.compare)
        self.start = QPushButton(objectName="start")
        self.start.clicked.connect(self.begin)
        buttons.addWidget(self.start)
        self.body, self.inside, self.side = body, inside, side
        self.compact = None
        self.show_page("Armour")

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if not hasattr(self, "body"):
            return
        compact = event.size().height() < 705
        if self.compact == compact:
            return
        self.compact = compact
        self.body.setContentsMargins(*((21, 13, 21, 12) if compact else (32, 26, 32, 24)))
        self.body.setSpacing(8 if compact else 14)
        self.inside.setContentsMargins(*((14, 11, 14, 10) if compact else (20, 18, 20, 16)))
        self.inside.setSpacing(7 if compact else 12)
        self.side.setSpacing(2 if compact else 4)
        self.setStyleSheet(
            STYLE
            + (
                """
        QPushButton#nav {padding:6px 12px}
        QLineEdit,QComboBox,QSpinBox,QPushButton {padding:7px 10px}
        QComboBox#action {padding:9px}
        QLabel#result, QLabel#note {padding:8px}
        QLabel#title {font-size:24px}
        QPushButton#start {padding:10px 20px}
        """
                if compact
                else ""
            )
        )
        self.fields.setSpacing(7 if compact else 8 if self.command == "migrate" else 12)

    def show_page(self, name, action=None):
        self.back = None
        self.page = name
        self.group.button(list(PAGES).index(name)).setChecked(True)
        title, self.tip, self.ops = PAGES[name]
        self.setWindowTitle("XSIAR  ·  " + title)
        self.title.setText(title)
        self.action.blockSignals(True)
        self.action.clear()
        for cmd, description, _ in self.ops:
            self.action.addItem(description, cmd)
            self.action.setItemData(self.action.count() - 1, description, Qt.ToolTipRole)
        if action:
            self.action.setCurrentIndex(self.action.findData(action))
        self.action.blockSignals(False)
        self.form()

    def form(self, *_):
        old = self.scroll.takeWidget()
        if old:
            old.hide()
            old.deleteLater()
        self.sheet = QWidget(objectName="sheet")
        self.fields = QVBoxLayout(self.sheet)
        self.fields.setContentsMargins(2, 3, 6, 3)
        self.fields.setSpacing(
            7 if self.compact else 8 if self.action.currentData() == "migrate" else 12
        )
        self.fields.setAlignment(Qt.AlignTop)
        self.command, title, fields = self.ops[self.action.currentIndex()]
        cmd = self.command
        self.action.setToolTip(title)
        self.start.setText(
            {
                "hybrid-keygen": "Create file keys",
                "sign-keygen": "Create signing keys",
                "keygen": "Create key pair",
                "recovery-keygen": "Create three pairs",
                "backup": "Migrate and verify",
                "armour": "Encrypt file",
                "unarmour": "Restore file",
                "check": "Verify file",
                "encrypt": "Encrypt and split",
                "import-ssh": "Import identity",
                "random": "Generate",
            }.get(cmd, title)
        )
        self.kit = None
        self.hint.setText(GUIDE.get(cmd, self.tip))
        if cmd == "encrypt" and self.page == "Migration":
            self.hint.setText(
                "Select any exported file, including SSH, RSA, PGP, a keystore or a token. Keep its original password. Use new XSIAR keys below. Live credentials stay unchanged."
            )
        self.extra.clear()
        self.extra.setReadOnly(False)
        self.extra.setVisible(cmd.startswith("text-"))
        self.extra.setPlaceholderText(
            "Enter your message" if cmd == "text-seal" else "Paste the encrypted Base64 message"
        )
        self.compare.hide()
        self.controls = []
        self.rows = {}
        self.suggestion = ""
        self.helper.setVisible(
            cmd in ("armour", "backup", "encrypt", "seal", "recovery-keygen")
        )
        self.helper.setText(
            {
                "armour": "+  Create file keys",
                "backup": "+  Create file keys",
                "encrypt": "+  Create recovery set",
                "recovery-keygen": "Apply A to all",
                "seal": "+  Create message keys",
            }.get(cmd, "")
        )
        self.result.setStyleSheet("")
        self.result.setText("Choose your inputs. Existing files are kept intact.")
        self.action.setVisible(len(self.ops) > 1)
        self.last_ok = None
        if cmd == "random":
            self.generator_form()
        for name, kind in fields:
            title = LABELS.get(name, name)
            if name == PRE[0]:
                title = "Save as"
            if name.startswith("Private key "):
                title = "First private key" if name.endswith("A") else "Second private key"
            if name.startswith("Part "):
                title = "First part" if name.endswith("A") else "Second part"
            if name == "--to":
                title = "Public key"
            if name == "--identity" and cmd == "backup":
                title = "Destination key"
            if name == "--old-identity":
                title = "Old private key"
            if name == "--new-identity":
                title = "New private key"
            if isinstance(kind, list):
                v = Choice()
                for option in kind:
                    v.addItem(CHOICES.get(option, option), option)
                v.setMinimumContentsLength(8)
                v.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
                v.currentIndexChanged.connect(self.edited)
            else:
                v = FileInput() if kind == "open" else QLineEdit()
                prompt = {
                    IN[0]: "Drop a file here or browse",
                    OUT[0]: "Choose a new file to save",
                    PRE[0]: "Choose a folder and base name, e.g. family",
                    "--context": "Optional   ·   You will need the same text to open the file",
                    "--source-context": "Original authenticated data, if any",
                    "--digest-file": "Optional   ·   SHA-256 of a trusted export",
                    "--old-identity": "Optional   ·   original .key",
                    "--new-identity": "Optional   ·   .key or leave blank for a new passphrase",
                    "--original": "Optional   ·   compare the original bytes",
                    "--to": "Optional   ·   .xhpub for hybrid encryption"
                    if cmd == "armour"
                    else "Optional   ·   ML-KEM .pub",
                    "--identity": "Private .xhkey for a recipient file, otherwise leave empty"
                    if cmd != "unseal"
                    else "Optional   ·   private .key",
                }.get(name, "")
                if name.startswith("Public key "):
                    prompt = "Holder " + name[-1] + "   ·   recovery .pub"
                if name.startswith("Part "):
                    prompt = "Choose a numbered .xsiar file"
                if name.startswith("Private key "):
                    prompt = (
                        "Choose a different holder’s .key"
                        if name.endswith("B")
                        else "Choose one holder’s .key"
                    )
                v.setPlaceholderText(prompt)
                if name in ("--context", "--source-context"):
                    v.setMaxLength(65536)
                if name == IN[0] and cmd in ("armour", "backup", "encrypt", "migrate", "seal"):
                    v.editingFinished.connect(self.suggest)
                v.textChanged.connect(self.edited)
            v.setAccessibleName(title)
            self.controls.append((name, v))
            row = self.row(title, v)
            self.rows[name] = row.parentWidget()
            if kind in ("open", "save"):
                b = QPushButton("Browse")
                b.setAccessibleName("Browse for " + title)
                b.clicked.connect(lambda _, field=v, k=kind: self.pick(field, k))
                row.addWidget(b)
        if cmd in (
            "armour",
            "encrypt",
            "backup",
            "check",
            "unarmour",
            "verify",
            "decrypt",
            "random",
            "hybrid-keygen",
            "recovery-keygen",
        ):
            note = label(
                {
                    "armour": "How to start     /     Choose a file, review the suggested output and click Encrypt file. Leave Public key blank to set a passphrase.",
                    "backup": "SSH, RSA, EC, PGP, certificates, keystores and custom formats work as files. Original passwords still apply. Rotate live tokens at their provider.",
                    "encrypt": "First time?   Create a recovery set, then choose Use these three keys. After encryption, verify two parts against your original.",
                    "verify": "For example, parts 1 and 3 work with private keys A and B. No plaintext is saved.",
                    "decrypt": "For example, parts 2 and 3 work with private keys A and C. The keys and parts must come from the original set.",
                    "random": "Words are selected independently and can repeat. Use a password manager to store the result. Nothing is copied automatically.",
                    "check": "Choose the same context text used during encryption. Leave it empty if none was used.",
                    "unarmour": "Keep the encrypted copy until you have opened the restored file in its original application.",
                    "hybrid-keygen": "Choose a private folder. Anyone with the public file can create an encrypted copy. Only the matching private file can unlock it.",
                    "recovery-keygen": "Use separate devices or accounts. For passkeys, match the holder and set code in the browser. Choosing both requires both factors every time.",
                }[cmd],
                "note",
            )
            note.setWordWrap(True)
            self.fields.addSpacing(4)
            self.fields.addWidget(note)
        self.steps = []
        if cmd == "encrypt":
            track = QHBoxLayout()
            track.setSpacing(8)
            for caption in ("1    Choose file", "2    Add keys", "3    Encrypt", "4    Verify"):
                step = label(caption, "step")
                step.setAlignment(Qt.AlignCenter)
                self.steps.append(step)
                track.addWidget(step, 1)
            self.fields.insertLayout(0, track)
        self.scroll.setWidget(self.sheet)
        self.edited()

    def row(self, title, value):
        widget = QWidget()
        row = QHBoxLayout(widget)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        lab = label(title, "field")
        lab.setFixedWidth(138)
        lab.setBuddy(value)
        row.addWidget(lab)
        row.addWidget(value, 1)
        self.fields.addWidget(widget)
        return row

    def generator_form(self):
        self.mode = Choice()
        self.mode.addItems(
            ["Passphrase   ·   random words", "Password   ·   random characters"]
        )
        self.row("Type", self.mode)
        self.words = QSpinBox()
        self.words.setRange(8, 64)
        self.words.setValue(12)
        self.sep = Choice()
        self.sep.addItems(["Hyphen   ( - )", "Space", "Dot   ( . )", "Underscore   ( _ )"])
        self.length = QSpinBox()
        self.length.setRange(15, 1024)
        self.length.setValue(48)
        self.options = [
            self.row("Words", self.words).parentWidget(),
            self.row("Separator", self.sep).parentWidget(),
            self.row("Length", self.length).parentWidget(),
        ]
        checks = QWidget()
        grid = QHBoxLayout(checks)
        grid.setContentsMargins(0, 0, 0, 0)
        self.checks = {}
        for group, name in zip(generator.GROUPS, ["a–z", "A–Z", "0–9", "Symbols"], strict=True):
            box_ = QCheckBox(name)
            box_.setChecked(True)
            grid.addWidget(box_)
            self.checks[group] = box_
            box_.toggled.connect(self.edited)
        self.options.append(self.row("Include", checks).parentWidget())
        for field in [self.mode, self.sep]:
            field.currentIndexChanged.connect(self.edited)
        for field in [self.words, self.length]:
            field.valueChanged.connect(self.edited)

    def show_step(self, active):
        for i, step in enumerate(self.steps):
            bg, fg = [("#eef3f8", "#49647b"), ("#d7f5ed", "#006453"), ("#0a6e68", "#ffffff")][
                2 if i == active else int(i < active)
            ]
            step.setStyleSheet(
                f"background:{bg}; color:{fg}; padding:8px 2px; border-radius:6px; font-weight:600; font-size:12px"
            )

    def edited(self, *_):
        if self.command in ("hash", "vault list") and self.extra.isReadOnly():
            self.extra.clear()
            self.extra.hide()
        self.compare.hide()
        cmd = self.command
        fields = dict(self.controls)
        self.result.setStyleSheet("")
        if cmd == "random":
            self.extra.clear()
            self.extra.hide()
            for i, row in enumerate(self.options):
                row.setVisible((i // 2) == self.mode.currentIndex())
            text = "Use a unique secret for each key. Clear this page after saving your result."
        elif cmd == "backup":
            fields["--identity"].setPlaceholderText(
                "Optional   ·   destination .xhkey or leave blank for passphrase"
            )
            text = "Choose a new passphrase or a destination X-Wing private file. Restore the .xsa in Files. No account credentials are changed."
        elif cmd == "armour":
            val = fields["--to"].text()
            text = (
                "Hybrid post-quantum key protection   ·   ML-KEM-768 + X25519. Verify the recipient fingerprint before sharing."
                if val
                else "Passphrase mode   ·   Use at least 15 characters. Choose a public .xhpub for hybrid post-quantum key protection."
            )
            if val.lower().endswith(".xspub"):
                text = "This is a signing key. Choose a file encryption .xhpub or clear the field for passphrase mode."
                self.result.setStyleSheet("background:#fff0e0;color:#8b4314")
        elif cmd == "migrate":
            source = fields["--from"].currentData()
            self.rows["--old-identity"].setVisible(source in ("xsb", "rsa-oaep-sha256"))
            self.rows["--source-context"].setVisible(
                source in (*commands.migration.AEAD, "xsb")
            )
            fields["--old-identity"].setPlaceholderText(
                "Required   ·   RSA private PEM or OpenSSH file"
                if source == "rsa-oaep-sha256"
                else "Optional   ·   original .key or leave empty for passphrase"
            )
            fields["--digest-file"].setPlaceholderText(
                ("Required" if source == "verified-export" else "Optional")
                + "   ·   trusted SHA-256 text file"
            )
            self.hint.setText(
                {
                    "fernet": "Choose a Fernet token file. Enter its original Base64 key in the private prompt. An API token belongs in Migrate any key or token file.",
                    "rsa-oaep-sha256": "Choose one raw RSA-OAEP ciphertext and its private PEM or OpenSSH key. SHA-256, MGF1-SHA256 and an empty label are required.",
                    "xsb": "Unlock a previous .xsb with its old .key or passphrase. Use fresh protection for the replacement.",
                    "verified-export": "Export plaintext in the original app. Choose a trusted text file containing its 64-character SHA-256 digest.",
                }.get(
                    source,
                    "Choose a binary record with a 12-byte nonce, ciphertext and 16-byte tag. Enter the original key as hex in the private prompt.",
                )
            )
            text = "Creates a verified .xsb message up to 16 MiB. For large files use Migrate any key or token file."
        elif cmd == "encrypt":
            ready = all(fields["Public key " + k].text() for k in "ABC")
            self.show_step(0 if not fields[IN[0]].text() else 2 if ready else 1)
            text = "Simulated phases   ·   Post-quantum ML-KEM-1024   ·   ChaCha20-Poly1305"
        elif cmd == "recovery-keygen":
            modes = [fields[f"--protect-{c}"].currentData() for c in "abc"]
            devices = sum(m != "phrase" for m in modes)
            text = [
                "Three passphrases. Use a different long passphrase for each holder.",
                "One passkey. The other two holders can recover together without a device.",
                "Two passkeys. Every recovery pair needs at least one passkey.",
                "Three passkeys. Every recovery pair needs two different passkeys.",
            ][devices]
            if devices:
                text += " A browser and passkey provider with PRF support are required."
        elif cmd in ("verify", "decrypt", "keygen"):
            text = "ML-KEM-1024   ·   Post-quantum key protection. Share only .pub files. Keep each holder’s .key separate."
        elif cmd == "hybrid-keygen":
            text = "X-Wing   ·   Hybrid post-quantum protection with ML-KEM-768 and X25519."
        elif cmd in ("import-ssh", "ssh-import"):
            text = "Import keeps the same server identity. For RSA key backups use Migration → Migrate any key or token file."
        else:
            text = "Keep an independent backup and test recovery before relying on the copy."
        self.result.setText(text)

    def select_kit_pair(self, index):
        """Offer all three pairs only for the set just created in this window."""
        pairs = ("AB", "BC", "AC")
        self.next_pair = (index + 1) % len(pairs)
        target = dict(self.controls)
        for slot, holder in zip("AB", pairs[index], strict=True):
            target["Private key " + slot].setText(f"{self.kit}-{holder}.key")
        a, b = pairs[index]
        c, d = pairs[self.next_pair]
        self.helper.setText(f"Use keys {c} + {d}")
        self.helper.show()
        self.result.setText(
            f"Keys {a} and {b} selected. Verify, then try another pair to check all three holders."
        )

    def create_keys(self):
        cmd = self.command
        if cmd == "verify" and self.kit:
            self.select_kit_pair(self.next_pair)
            return
        if cmd == "recovery-keygen":
            fields = dict(self.controls)
            for c in "bc":
                fields[f"--protect-{c}"].setCurrentIndex(fields["--protect-a"].currentIndex())
            return
        page = self.page
        old = {k: field_text(v) for k, v in self.controls}
        self.show_page(
            "Keys",
            {
                "armour": "hybrid-keygen",
                "backup": "hybrid-keygen",
                "encrypt": "recovery-keygen",
                "seal": "keygen",
            }[cmd],
        )
        self.back = (cmd, old, self.command, page)

    def prepare_check(self):
        fields = {k: field_text(v) for k, v in self.controls}
        if self.command == "encrypt":
            prefix = fields[PRE[0]]
            kit = self.kit
            self.show_page("Recovery", "verify")
            target = dict(self.controls)
            for i, letter in enumerate("AB", 1):
                target["Part " + letter].setText(f"{prefix}.{i}.xsiar")
            target["--original"].setText(fields[IN[0]])
            if kit and all(fields["Public key " + c] == f"{kit}-{c}.pub" for c in "ABC"):
                self.kit = kit
                self.select_kit_pair(0)
                return
            self.result.setText(
                "Select any two private .key files from this set, then verify against the original."
            )
            return
        if self.command in ("hybrid-keygen", "keygen", "recovery-keygen"):
            prefix = fields[PRE[0]]
            cmd = {"hybrid-keygen": "armour", "keygen": "seal", "recovery-keygen": "encrypt"}[
                self.command
            ]
            old = self.back[1] if self.back and self.back[2] == self.command else {}
            if old:
                cmd = self.back[0]
            self.show_page(
                self.back[3]
                if old
                else {
                    "armour": "Armour",
                    "backup": "Migration",
                    "seal": "Messages",
                    "encrypt": "Recovery",
                }[cmd],
                cmd,
            )
            target = dict(self.controls)
            for name, val in old.items():
                v = target[name]
                if isinstance(v, QComboBox):
                    v.setCurrentIndex(v.findData(val))
                else:
                    v.setText(val)
            if cmd == "backup":
                target["--identity"].setText(prefix + ".xhkey")
            elif cmd == "encrypt":
                self.kit = prefix
                for letter in "ABC":
                    target["Public key " + letter].setText(f"{prefix}-{letter}.pub")
            else:
                target["--to"].setText(prefix + (".pub" if cmd == "seal" else ".xhpub"))
            return
        self.show_page("Armour", "check")
        target = dict(self.controls)
        target[IN[0]].setText(fields[OUT[0]])
        target["--original"].setText(fields[IN[0]])
        target["--context"].setText(fields["--context"])
        self.result.setText(
            "Select the matching private .xhkey file, then verify."
            if fields.get("--to")
            else "Click Verify file and enter your passphrase again."
        )

    def suggest(self):
        fields = dict(self.controls)
        if IN[0] not in fields or self.command not in (
            "armour",
            "backup",
            "encrypt",
            "migrate",
            "seal",
        ):
            return
        source = fields[IN[0]].text()
        target = fields.get(OUT[0], fields.get(PRE[0]))
        if target.text() and target.text() != self.suggestion:
            return
        try:
            self.suggestion = _suggest_copy(source)
            if self.suggestion and self.command in ("encrypt", "migrate", "seal"):
                extension = ".split" if self.command == "encrypt" else ".xsb"
                self.suggestion = next(
                    (
                        source + extension + (f".{i}" if i else "")
                        for i in range(100)
                        if not any(
                            os.path.lexists(
                                source + extension + (f".{i}" if i else "") + suffix
                            )
                            for suffix in (
                                [".1.xsiar", ".2.xsiar", ".3.xsiar"]
                                if self.command == "encrypt"
                                else [""]
                            )
                        )
                    ),
                    "",
                )
        except (ValueError, OSError):
            self.suggestion = ""
        target.setText(self.suggestion)

    def pick(self, value, kind):
        name = next(k for k, v in self.controls if v is value)
        ext = {
            "--to": "xhpub" if self.command == "armour" else "pub",
            "--identity": "key" if self.command == "unseal" else "xhkey",
            "--new-identity": "key",
            "Private .xskey": "xskey",
            "Trusted .xspub": "xspub",
            "Private .xhkey": "xhkey",
        }.get(name)
        if name.startswith("Public key "):
            ext = "pub"
        if name.startswith("Private key "):
            ext = "key"
        if name.startswith("Part "):
            ext = "xsiar"
        if name == IN[0] and self.command in ("check", "unarmour"):
            ext = "xsa"
        if name == "--old-identity" and dict(self.controls)["--from"].currentData() == "xsb":
            ext = "key"
        if kind == "open":
            pattern = f"XSIAR (*.{ext});;All files (*)" if ext else "All files (*)"
            path, _ = QFileDialog.getOpenFileName(
                self, "Choose " + value.accessibleName(), "", pattern
            )
        else:
            prefix = name == PRE[0]
            path, _ = QFileDialog.getSaveFileName(
                self,
                "Choose a base name without extensions" if prefix else "Choose a new file",
                value.text(),
            )
        if path:
            value.setText(path)
            if name == IN[0]:
                self.suggest()

    def begin(self):
        if self.worker and self.worker.isRunning():
            return
        self.last_ok = None
        self.compare.hide()
        if self.extra.isReadOnly():
            self.extra.clear()
            self.extra.hide()
        args = {"backup": "migrate-file", "import-ssh": "ssh-import"}.get(
            self.command, self.command
        ).split()
        for name, v in self.controls:
            if self.rows[name].isHidden():
                continue
            data = field_text(v)
            if name.startswith("--"):
                if data:
                    args.append(name + "=" + data)
            elif not data or data.startswith("-"):
                self.done(False, "Choose a value for " + v.accessibleName() + ".")
                return
            else:
                args.append(data)
        content = self.extra.toPlainText()
        if self.command == "random":
            if self.mode.currentIndex() == 0:
                content = {
                    "words": self.words.value(),
                    "separator": list(generator.SEPARATORS)[self.sep.currentIndex()],
                }
            else:
                content = {
                    "length": self.length.value(),
                    "groups": [k for k, v in self.checks.items() if v.isChecked()],
                }
        self.worker = Worker(args, content)
        self.worker.asked.connect(self.prompt)
        self.worker.progress.connect(self.result.setText)
        self.worker.result.connect(self.done)
        self.worker.finished.connect(self.ready)
        self.panel.setEnabled(False)
        self.result.setStyleSheet("")
        self.result.setText("Working locally. Complete any verification prompts.")
        self.progress.show()
        self.worker.start()

    @Slot()
    def ready(self):
        self.progress.hide()
        self.panel.setEnabled(True)

    @Slot(str)
    def prompt(self, msg):
        answer, ok = QInputDialog.getText(self, "Private verification", msg, QLineEdit.Password)
        self.worker.answers.put(answer if ok else None)

    @Slot(bool, str)
    def done(self, ok, text):
        self.last_ok = ok
        cmd = self.command
        if ok and (cmd.startswith("text-") or cmd in ("random", "vault list", "hash")):
            self.extra.show()
            self.extra.setPlainText(text)
            self.extra.setReadOnly(cmd in ("random", "vault list", "hash"))
            text = "Completed. Clear this view when finished."
        if ok and cmd in (
            "armour",
            "hybrid-keygen",
            "keygen",
            "recovery-keygen",
            "encrypt",
        ):
            self.compare.setText(
                {
                    "keygen": "Use for a message",
                    "recovery-keygen": "Use these three keys",
                    "hybrid-keygen": "Use for migration"
                    if self.back and self.back[0] == "backup"
                    else "Use public key",
                    "encrypt": "Verify two parts",
                }.get(cmd, "Set up verification")
            )
            self.compare.show()
            if cmd == "encrypt":
                self.show_step(3)
            if cmd in ("armour", "backup"):
                text = (
                    text.split(". ", 1)[0] + ". Compare the encrypted copy with your original."
                )
        if ok and cmd in ("verify", "check") and dict(self.controls)["--original"].text():
            text += " The contents match the original."
        self.result.setStyleSheet(
            "background:#dcf4eb;color:#085d4c" if ok else "background:#fff0e0;color:#8b4314"
        )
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
