"""Local XSIAR desktop. The installed CLI and desktop share the same operations."""

import sys
from pathlib import Path
from queue import Queue

from PySide6.QtCore import QSize, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QCloseEvent, QDragEnterEvent, QDropEvent, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from . import cli, generator, migration
from .errors import XsiarError, require
from .lifecycle import DURATIONS

STYLE = """
QWidget {font-size:14px; color:#182b42;}
QMainWindow,#base,QScrollArea,QScrollArea>QWidget>QWidget {background:#f4f7fa;}
#sidebar {background:#0e1c35;} #brand {font-size:23px;font-weight:700;letter-spacing:2px;color:white}
#category {font-size:11px;font-weight:700;letter-spacing:1.6px;color:#92a9c5}
#version {color:#adbed2;font-size:12px;}
QPushButton {padding:9px 14px;border:1px solid #cedae4;color:#203851;background:white;border-radius:7px;font-weight:600}
QPushButton:hover {background:#e6f6f4;border-color:#7bc4bd}
QPushButton:disabled {color:#8591a2}
QPushButton#nav {border:0;background:transparent;color:#d5dfed;text-align:left;font-weight:500;padding:12px}
QPushButton#nav:checked {background:#214059;color:#91f2d4;font-weight:700}
QPushButton#nav:hover {background:#273c57}
QPushButton#primary {background:#00796b;color:white;padding:12px 24px;border:0;font-size:15px}
QPushButton#primary:hover {background:#006256} QPushButton#primary:disabled{background:#6b8c94}
#title {font-size:29px;font-weight:700;letter-spacing:-0.6px}
#subtitle,#description {color:#4d6278;font-size:13px}
#eyebrow {font-size:11px;color:#006b5f;font-weight:700;letter-spacing:1.4px}
#section {font-weight:700;font-size:16px} #card {background:white;border:1px solid #dbe4ec;border-radius:13px;}
QLineEdit,QComboBox,QSpinBox {background:#f9fbfd;border:1px solid #cddae5;border-radius:6px;padding:8px;min-height:18px;}
QLineEdit:focus,QComboBox:focus,QSpinBox:focus {border:1px solid #088b78;}
QLineEdit {selection-background-color:#00796b;}
QLabel {background:transparent;} QScrollArea {border:none}
#danger {background:#fff1df;color:#7d441b;padding:11px;border-radius:8px;font-size:13px}
#success {background:#dcf6ed;color:#075d50;padding:11px;border-radius:8px}
#footer {background:white;border-top:1px solid #dae4ed;}
QCheckBox {spacing:7px;font-size:13px}
"""
PAGES = (
    (
        "seal",
        "Protect a file",
        "Create a signed, encrypted copy. Your original stays readable.",
        "Protect file",
        "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
    ),
    (
        "unseal",
        "Open a file",
        "Verify the signer and unlock every recipient key. Choose a new output name.",
        "Open file",
        "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0 M12 14v3",
    ),
    (
        "verify",
        "Verify a file",
        "Check the signer, inspect the packet or compare it with the original.",
        "Run check",
        "M12 2L3 6v5q0 7 9 11q9-4 9-11V6z M8 12l3 3 5-6",
    ),
    (
        "migrate-file",
        "Migrate a copy",
        "Protect an exported key or other file. Verify the new copy before saving it.",
        "Migrate and verify",
        "M3 7h18l-4-4 M21 17H3l4 4",
    ),
    (
        "setup",
        "Set up keys",
        "Create one signing pair and 2 to 32 recipient keys. All chosen keys will be required.",
        "Create keys",
        "M14 12a6 6 0 1 0-3-3L2 18v4h5v-3h3v-3z M17 7h.1",
    ),
    (
        "password",
        "Passphrases",
        "Generate a new passphrase locally. Keep it out of screenshots and shared terminals.",
        "Generate",
        "M2 5h20v14H2z M5 12h2 M11 12h2 M17 12h2",
    ),
    (
        "tools",
        "File tools",
        "Check a passkey, calculate a file digest or work with signatures.",
        "Run tool",
        "M3 6h18v14H3z M9 6V3h6v3 M3 11h18 M10 11v2h4v-2",
    ),
)
METHODS = (
    ("Browser passkey", "browser"),
    ("Device-bound passkey", "browser-bound"),
    ("Local passphrase", "software"),
    ("USB security key", "fido2"),
    ("Device-bound USB", "fido2-bound"),
)
ICON = Path(__file__).with_name("icon.png")


def icon(path: str) -> QIcon:
    """Draw an embedded navigation symbol. No external resource loading."""
    art = QPixmap(40, 40)
    art.fill(Qt.GlobalColor.transparent)
    paint = QPainter(art)
    svg = QSvgRenderer(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path stroke="#a1e6da" stroke-width="1.8" fill="none" stroke-linejoin="round" stroke-linecap="round" d="{path}"/></svg>'.encode()
    )
    svg.render(paint)
    paint.end()
    return QIcon(art)


def label(value: str, style: str = "description") -> QLabel:
    """Use literal text for user paths. Does not escape other applications."""
    item = QLabel(value)
    item.setTextFormat(Qt.TextFormat.PlainText)
    item.setObjectName(style)
    item.setWordWrap(True)
    return item


class LocalFile(QLineEdit):
    """Collect only a single local drop. It is still checked before opening."""

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        """No remote resources are downloaded."""
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        """Fill a field only. Never begin an operation on drop."""
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile():
            self.setText(urls[0].toLocalFile())
            event.acceptProposedAction()
        else:
            event.ignore()


class Job(QThread):
    """Keep file operations off the UI thread. No cancellation during a write."""

    question = Signal(str)
    report = Signal(str)
    result = Signal(bool)

    def __init__(self, commands: list[list[str]]) -> None:
        """Capture command paths only. No passphrases are stored in arguments."""
        super().__init__()
        self.commands = commands
        self.answers: Queue[str | None] = Queue()

    def ask(self, title: str) -> str:
        """Block for one masked response. Python cannot guarantee erasure."""
        self.question.emit(title)
        answer = self.answers.get()
        if not answer:
            raise XsiarError()
        return answer

    def run(self) -> None:
        """Delegate to the checked command paths. Never report the failing key."""
        try:
            for command in self.commands:
                cli.interact(command, self.ask, self.report.emit)
        except (Exception, SystemExit):
            self.result.emit(False)
        else:
            self.result.emit(True)


class Window(QMainWindow):
    """Single local operation at a time. The desktop is not a trust anchor."""

    def __init__(self) -> None:
        """Build an empty session. Never load paths or passwords from a previous session."""
        super().__init__()
        self.setWindowTitle("XSIAR   •   File security")
        self.setWindowIcon(QIcon(str(ICON)))
        self.resize(1080, 855)
        self.setMinimumSize(800, 570)
        self.setStyleSheet(STYLE)
        self.job: Job | None = None
        self.folder: Path | None = None
        self.rows: dict[str, QWidget] = {}
        self.unlock_choices: list[QComboBox] = []
        self.test_running = False
        self.secret_timer = QTimer(self)
        self.secret_timer.setSingleShot(True)
        self.secret_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self.secret_timer.setInterval(60_000)
        self.secret_timer.timeout.connect(self.clear_generated)
        self.methods: list[str] = []
        self.group_suite = "chacha"
        self.nav: list[QPushButton] = []
        self.inputs: dict[str, QLineEdit] = {}
        self.choices: dict[str, QComboBox] = {}
        self.lists: dict[str, list[str]] = {}
        self.flags: dict[str, QCheckBox] = {}
        self.previous = ""
        container = QWidget()
        container.setObjectName("base")
        self.setCentralWidget(container)
        layout = QHBoxLayout(container)
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)
        side = QFrame()
        side.setFixedWidth(218)
        side.setObjectName("sidebar")
        layout.addWidget(side)
        nav = QVBoxLayout(side)
        nav.setContentsMargins(16, 24, 16, 24)
        nav.setSpacing(6)
        logo = QHBoxLayout()
        pic = QLabel()
        pic.setPixmap(QIcon(str(ICON)).pixmap(44, 44))
        logo.addWidget(pic)
        logo.addWidget(label("XSIAR", "brand"), 1)
        nav.addLayout(logo)
        for i, (_, name, _, _, drawing) in enumerate(PAGES):
            if i in (0, 4):
                nav.addSpacing(21)
                nav.addWidget(label("   FILES" if i == 0 else "   KEYS & TOOLS", "category"))
                nav.addSpacing(4)
            button = QPushButton(icon(drawing), "  " + name)
            button.setIconSize(QSize(19, 19))
            button.setObjectName("nav")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, index=i: self.show_page(index))
            nav.addWidget(button)
            self.nav.append(button)
        nav.addStretch()
        self.test_button = QPushButton("Run self-test")
        self.test_button.setToolTip("Test both ciphers with temporary keys and a sample message.")
        self.test_button.clicked.connect(self.self_test)
        nav.addWidget(self.test_button)
        nav.addWidget(label("   XSIAR  0.8.1", "version"))
        nav.addWidget(label("   Local file security", "version"))
        right = QVBoxLayout()
        layout.addLayout(right, 1)
        self.viewport_area = QScrollArea()
        self.viewport_area.setWidgetResizable(True)
        right.addWidget(self.viewport_area, 1)
        footer = QFrame()
        footer.setObjectName("footer")
        bottom = QHBoxLayout(footer)
        bottom.setContentsMargins(30, 15, 30, 15)
        self.status = label("")
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bottom.addWidget(self.status, 1)
        self.go = QPushButton()
        self.go.setObjectName("primary")
        self.go.clicked.connect(self.start)
        bottom.addWidget(self.go)
        right.addWidget(footer)
        self.show_page(0)

    def card(self, title: str) -> QVBoxLayout:
        """Group related fields. No filesystem access."""
        frame = QFrame()
        frame.setObjectName("card")
        stack = QVBoxLayout(frame)
        stack.setSpacing(11)
        stack.setContentsMargins(20, 16, 20, 18)
        stack.addWidget(label(title, "section"))
        self.stack.addWidget(frame)
        return stack

    def row(self, box: QVBoxLayout, title: str) -> QHBoxLayout:
        """Align controls without relying on a monitor size."""
        line = QHBoxLayout()
        name = label(title, "field")
        name.setFixedWidth(127)
        line.addWidget(name)
        box.addLayout(line)
        return line

    def field_row(self, box: QVBoxLayout, title: str, key: str) -> QHBoxLayout:
        """Group controls so unused fields are hidden. Validation stays in the CLI."""
        wrap = QWidget()
        self.rows[key] = wrap
        box.addWidget(wrap)
        line = QHBoxLayout(wrap)
        line.setContentsMargins(0, 0, 0, 0)
        name = label(title, "field")
        name.setFixedWidth(127)
        line.addWidget(name)
        return line

    def path(
        self,
        box: QVBoxLayout,
        key: str,
        title: str,
        hint: str,
        mode: str = "open",
        suffix: str = "",
    ) -> None:
        """Collect paths locally. Validation and no-clobber rules are enforced when run."""
        line = self.field_row(box, title, key)
        field = LocalFile() if mode in ("open", "save") else QLineEdit()
        field.setPlaceholderText(hint)
        self.inputs[key] = field
        line.addWidget(field, 1)
        if mode == "text":
            return
        button = QPushButton("Browse")
        line.addWidget(button)
        if mode == "many":
            field.setReadOnly(True)
            button.setText("Select")
            button.setToolTip("Replace the selection with files from one folder.")
            add = QPushButton("Add")
            add.setToolTip("Add keys from another folder.")
            line.addWidget(add)

            def append() -> None:
                """Merge selections in order. The core also checks fingerprints."""
                items, _ = QFileDialog.getOpenFileNames(self, title, "", f"XSIAR (*{suffix})")
                if items:
                    self.set_list(key, list(dict.fromkeys([*self.lists.get(key, []), *items])))

            add.clicked.connect(append)

        def choose() -> None:
            """Use native selection without attempting to read protected content."""
            filters = f"XSIAR (*{suffix})" if suffix else "All files (*)"
            if mode == "many":
                items, _ = QFileDialog.getOpenFileNames(self, title, "", filters)
                if items:
                    self.set_list(key, items)
                return
            if mode == "folder":
                picked = QFileDialog.getExistingDirectory(self, title)
            elif mode == "save":
                picked = QFileDialog.getSaveFileName(self, title, field.text(), filters)[0]
            else:
                picked = QFileDialog.getOpenFileName(self, title, "", filters)[0]
            if picked:
                field.setText(picked)

        button.clicked.connect(choose)

    def set_list(self, key: str, items: list[str]) -> None:
        """Preview selected names. Trust and duplication checks run in the core."""
        self.lists[key] = items
        field = self.inputs[key]
        field.setText(f"{len(items)} selected   ·   " + ", ".join(Path(x).name for x in items))
        field.setCursorPosition(0)
        field.setToolTip("\n".join(items))
        if key == "key" and "method" in self.choices:
            self.refresh_methods()

    def choice(
        self, box: QVBoxLayout, key: str, title: str, values: tuple[tuple[str, str], ...]
    ) -> QComboBox:
        """Show explicit supported options. No silent provider fallback."""
        combo = QComboBox()
        for name, code in values:
            combo.addItem(name, code)
        self.field_row(box, title, key).addWidget(combo, 1)
        self.choices[key] = combo
        return combo

    def flag(self, box: QVBoxLayout, key: str, title: str) -> None:
        """Offer an unchecked option. Does not override trust checks."""
        item = QCheckBox(title)
        self.flags[key] = item
        box.addWidget(item)

    def suite(self, box: QVBoxLayout) -> None:
        """Require the selected public bundles to use the same suite."""
        combo = self.choice(
            box,
            "suite",
            "File cipher",
            (("ChaCha20-Poly1305   ·   Default", "chacha"), ("AES-256-GCM", "aes256")),
        )
        combo.setCurrentIndex(int(self.group_suite == "aes256"))

    def show_page(self, index: int) -> None:
        """Build the selected task. Secret results are discarded on navigation."""
        if self.job is not None:
            return
        for i, b in enumerate(self.nav):
            b.setChecked(i == index)
        self.clear_generated()
        self.rows.clear()
        self.unlock_choices.clear()
        self.inputs.clear()
        self.choices.clear()
        self.lists.clear()
        self.flags.clear()
        self.previous = ""
        self.mode, title, help_text, action, _ = PAGES[index]
        self.go.setText(action)
        self.status.setText("Ready" if index else "Choose a file and the recipients’ public keys.")
        body = QWidget()
        self.stack = QVBoxLayout(body)
        self.stack.setContentsMargins(31, 27, 31, 20)
        self.stack.setSpacing(12)
        self.stack.addWidget(
            label(
                "XSIAR    /    "
                + (
                    "FILE SECURITY"
                    if index < 4
                    else "KEY MANAGEMENT"
                    if index == 4
                    else "UTILITIES"
                ),
                "eyebrow",
            )
        )
        self.stack.addWidget(label(title, "title"))
        self.stack.addWidget(label(help_text, "subtitle"))
        if index < 4:
            self.file_page()
        elif self.mode == "setup":
            card = self.card("1    Choose a private folder")
            self.path(card, "folder", "Save keys in", "Choose an empty folder", "folder")
            self.suite(card)
            card.addWidget(
                label("Keep the signing key private. Share the verification file with readers.")
            )
            card = self.card("2    Set protection for each recipient")
            self.holder_count = QSpinBox()
            self.holder_count.setRange(2, 32)
            self.holder_count.setValue(3)
            line = self.row(card, "Keys required")
            line.addWidget(self.holder_count)
            line.addWidget(
                label("No device needed for local keys. Use a different passphrase for each."), 1
            )
            for i in range(32):
                method = self.choice(card, f"method{i}", f"Holder {i + 1}", METHODS)
                method.setCurrentIndex(method.findData("software"))
                expiry = QComboBox()
                for duration in DURATIONS:
                    expiry.addItem("Never" if duration == "never" else duration, duration)
                expiry.setAccessibleName(f"Holder {i + 1} expiry")
                self.choices[f"expires{i}"] = expiry
                row = self.rows[f"method{i}"].layout()
                if row:
                    row.addWidget(label("Expires"))
                    row.addWidget(expiry)
            self.holder_count.valueChanged.connect(self.show_holders)
            self.show_holders(3)
            card.addWidget(
                label(
                    "A browser passkey can use a compatible phone or computer. A USB key needs a connected authenticator."
                )
            )
            self.stack.addWidget(
                label(
                    "Use separate devices or accounts for independent custody. Losing any required key permanently prevents access.",
                    "danger",
                )
            )
        elif self.mode == "password":
            card = self.card("Generator settings")
            self.choice(
                card, "kind", "Format", (("Random words", "words"), ("Random characters", "length"))
            )
            self.count = QSpinBox()
            self.row(card, "Length").addWidget(self.count)
            self.count.setRange(8, 64)
            self.count.setValue(16)
            self.choices["kind"].currentIndexChanged.connect(self.password_format)
            self.choice(
                card, "separator", "Separator", tuple((s.title(), s) for s in generator.SEPARATORS)
            )
            self.path(card, "generated", "Result", "Generate to reveal a new value", "text")
            self.inputs["generated"].setReadOnly(True)
            self.alphabet = QWidget()
            groups = QHBoxLayout(self.alphabet)
            groups.setContentsMargins(0, 0, 0, 0)
            for code, text in (
                ("lower", "Lowercase"),
                ("upper", "Uppercase"),
                ("digits", "Digits"),
                ("symbols", "Symbols"),
            ):
                item = QCheckBox(text)
                item.setChecked(True)
                item.toggled.connect(self.clear_generated)
                self.flags[code] = item
                groups.addWidget(item)
            card.addWidget(self.alphabet)
            self.alphabet.hide()
            self.count.valueChanged.connect(self.clear_generated)
            self.choices["separator"].currentIndexChanged.connect(self.clear_generated)
            clear = QPushButton("Clear result")
            clear.clicked.connect(self.clear_generated)
            card.addWidget(clear)
            card.addWidget(
                label(
                    "The result clears after 60 seconds or when you leave this page. Copies on your clipboard remain."
                )
            )
        else:
            card = self.card("Local tools")
            self.choice(
                card,
                "tool",
                "Operation",
                (
                    ("SHA-256 digest", "hash"),
                    ("Check an existing passkey", "passkey-check"),
                    ("Sign a file", "sign"),
                    ("Verify a detached signature", "verify-signature"),
                ),
            )
            self.path(card, "src", "Input file", "Choose a file")
            self.path(card, "signature", "Signature", "Existing signature for verification")
            self.path(card, "out", "New signature", "New .sig path for signing", "save")
            self.path(card, "sign", "Signing key", "Required to sign a file", "open", ".xsign")
            self.path(
                card, "trust", "Trusted signer", "Required for verification", "open", ".xverify"
            )
            self.path(
                card, "descriptor", "Passkey file", "Select the passkey’s .xsk file", "open", ".xsk"
            )
            self.choice(
                card,
                "provider",
                "Use",
                (("Browser passkey", "browser"), ("USB security key", "fido2")),
            )
            self.choices["tool"].currentIndexChanged.connect(self.tool_fields)
            self.tool_fields()
        self.stack.addStretch()
        self.viewport_area.setWidget(body)
        self.viewport_area.verticalScrollBar().setValue(0)
        if self.folder:
            self.fill_group()

    def file_page(self) -> None:
        """Offer file and holder selection. No implicit key discovery from ciphertext."""
        card = self.card("1    Select a file")
        if self.mode == "verify":
            self.choice(
                card,
                "verify",
                "Operation",
                (
                    ("Verify both signatures", "verify"),
                    ("Inspect metadata only", "inspect"),
                    ("Compare decrypted bytes with original", "check"),
                ),
            )
        self.path(card, "src", "Input file", "Drop a local file here or browse")
        if self.mode != "verify":
            self.path(card, "out", "Save copy as", "Suggested after you select a file", "save")
            self.inputs["src"].textChanged.connect(self.suggest)
        else:
            self.path(card, "original", "Original file", "Only for comparison")
        if self.mode == "migrate-file":
            self.choice(
                card,
                "migration",
                "Source format",
                tuple(
                    ("Exported file or key (exact bytes)" if k == "export" else k.upper(), k)
                    for k in migration.FORMATS
                ),
            )
            self.path(
                card, "digest", "Trusted digest", "Optional file containing a SHA-256 hex digest"
            )
            self.path(card, "identity", "Source key", "Original key file for this format")
            self.path(
                card,
                "source_context",
                "Original context",
                "Associated text used by the original application",
                "text",
            )
            self.flag(card, "old", "Prompt for the original file or key password")
            self.migration_help = label("")
            card.addWidget(self.migration_help)
            self.choices["migration"].currentIndexChanged.connect(self.source_fields)
            self.source_fields()
        card = self.card("2    Choose your keys")
        if self.mode in ("seal", "migrate-file"):
            self.path(card, "sign", "Signing key", "Private signing key (.xsign)", "open", ".xsign")
            self.path(
                card, "to", "Recipients", "Select 2 to 32 public bundles (.xpk)", "many", ".xpk"
            )
            self.suite(card)
            self.path(
                card, "revocations", "Revocations", "Optional signed list (.xrv)", "open", ".xrv"
            )
            card.addWidget(
                label(
                    "Each recipient uses ML-KEM-1024 and X25519. All keys are needed to open the copy."
                )
            )
        else:
            self.path(
                card,
                "trust",
                "Trusted signer",
                "Independently verified .xverify file",
                "open",
                ".xverify",
            )
        if self.mode != "seal":
            self.path(
                card,
                "key",
                "Holder files",
                "Select every .xsk file for opening or comparison",
                "many",
                ".xsk",
            )
            self.choice(
                card,
                "method",
                "Unlock with",
                (
                    ("Passphrases or browser passkeys", "browser"),
                    ("USB security key", "fido2"),
                    ("Choose separately for each key", "group"),
                ),
            )
            self.unlock_box = QWidget()
            self.unlock_layout = QVBoxLayout(self.unlock_box)
            self.unlock_layout.setContentsMargins(0, 0, 0, 0)
            card.addWidget(self.unlock_box)
            self.choices["method"].currentIndexChanged.connect(self.refresh_methods)
            self.refresh_methods()
        parent = card.parentWidget()
        if parent is None:
            raise RuntimeError("Missing key controls")
        self.key_card = parent
        self.path(card, "context", "Context", "Optional text to supply again when opening", "text")
        if self.mode == "verify":
            self.choices["verify"].currentIndexChanged.connect(self.verify_fields)
            self.verify_fields()
        if self.mode in ("seal", "migrate-file"):
            self.flag(card, "factor", "Require an additional file passphrase")
            self.stack.addWidget(
                label(
                    "No recovery. Losing one key or the extra passphrase permanently locks the file.",
                    "danger",
                )
            )
        create = QPushButton("Set up new keys")
        create.clicked.connect(lambda: self.show_page(4))
        self.stack.addWidget(create)

    def show_holders(self, count: int) -> None:
        """Show exactly the requested rows. Does not alter existing credentials."""
        for i in range(32):
            self.rows[f"method{i}"].setVisible(i < count)

    def source_fields(self) -> None:
        """Explain source-specific imports. Never infer a secret format."""
        kind = self.choices["migration"].currentData()
        self.rows["identity"].setVisible(kind != "export")
        self.flags["old"].setVisible(kind in ("xsa", "xsb", "rsa-oaep-sha256"))
        self.rows["source_context"].setVisible(kind not in ("export", "fernet", "rsa-oaep-sha256"))
        self.migration_help.setText(
            {
                "export": "For an SSH or RSA key, certificate or token, select its exported file. The verified copy preserves every byte. Account access stays unchanged.",
                "xsa": "Use the original Armour password or the matching X-Wing identity and its password.",
                "xsb": "Use the original 32-byte key, password or legacy ML-KEM identity with its password.",
                "fernet": "Choose the original 44-byte Fernet key file without a trailing newline.",
                "rsa-oaep-sha256": "Choose a PEM or OpenSSH private key. The source must be a single RSA-OAEP SHA-256 ciphertext.",
            }.get(
                kind,
                "Choose the raw original symmetric key. Input must contain the 12-byte nonce, ciphertext and 16-byte authentication tag.",
            )
        )

    def verify_fields(self) -> None:
        """Require private keys only for a comparison. Metadata alone proves no origin."""
        mode = self.choices["verify"].currentData()
        self.rows["original"].setVisible(mode == "check")
        self.rows["key"].setVisible(mode == "check")
        self.rows["method"].setVisible(mode == "check")
        self.key_card.setVisible(mode != "inspect")
        self.unlock_box.setVisible(
            mode == "check" and self.choices["method"].currentData() == "group"
        )
        self.status.setText(
            {
                "inspect": "Metadata is unverified. No keys are required.",
                "verify": "Choose the packet and trusted signer. No recipient keys are required.",
                "check": "Choose the packet, original file, signer and every private-use key.",
            }[mode]
        )

    def tool_fields(self) -> None:
        """Show only the inputs read by the selected tool. Never cache a PIN."""
        cmd = self.choices["tool"].currentData()
        fields = {
            "hash": {"src"},
            "sign": {"src", "sign", "out"},
            "verify-signature": {"src", "signature", "trust"},
            "passkey-check": {"descriptor", "provider"},
        }
        for name, row in self.rows.items():
            if name != "tool":
                row.setVisible(name in fields[cmd])
        self.status.setText(
            "This checks an existing passkey. It does not create a credential."
            if cmd == "passkey-check"
            else "Ready"
        )

    def refresh_methods(self) -> None:
        """Associate unlock methods with explicit local paths. Never inspect secrets here."""
        while self.unlock_layout.count():
            item = self.unlock_layout.takeAt(0)
            if item is None:
                break
            child = item.widget()
            if child:
                child.hide()
                child.deleteLater()
        self.unlock_choices.clear()
        active = self.choices["method"].currentData() == "group"
        self.unlock_box.setVisible(active)
        if not active:
            return
        paths = self.lists.get("key", [])
        if not paths:
            self.unlock_layout.addWidget(label("Choose the holder files to set each method."))
        for i, path in enumerate(paths):
            row = QWidget()
            line = QHBoxLayout(row)
            line.setContentsMargins(0, 0, 0, 0)
            name = label(f"{i + 1}   {Path(path).name}")
            name.setToolTip(path)
            line.addWidget(name, 1)
            picker = QComboBox()
            for text, code in METHODS:
                picker.addItem(text, code)
            picker.setAccessibleName(f"Method for file {i + 1}")
            selected = "software"
            if self.folder:
                for j, method in enumerate(self.methods, 1):
                    if Path(path) == self.folder / "team" / f"holder-{j:02d}.xsk":
                        selected = method
            picker.setCurrentIndex(picker.findData(selected))
            line.addWidget(picker, 1)
            self.unlock_choices.append(picker)
            self.unlock_layout.addWidget(row)

    def fill_group(self) -> None:
        """Reuse only a set explicitly created in this session. Does not cache passwords."""
        if not self.folder:
            return
        for name, ext in (("sign", "xsign"), ("trust", "xverify")):
            if name in self.inputs:
                self.inputs[name].setText(str(self.folder / ("owner." + ext)))
        for name, ext in (("to", "xpk"), ("key", "xsk")):
            if name in self.inputs:
                self.set_list(
                    name,
                    [
                        str(self.folder / "team" / f"holder-{i:02d}.{ext}")
                        for i in range(1, len(self.methods) + 1)
                    ],
                )
        if "method" in self.choices:
            self.choices["method"].setCurrentIndex(2)
            if self.mode == "verify":
                self.verify_fields()

    @Slot()
    def clear_generated(self) -> None:
        """Reset the visible result and undo history. Cannot clear external copies."""
        self.secret_timer.stop()
        field = self.inputs.get("generated")
        if field is not None:
            field.setText("")
            self.status.setText("Result cleared.")

    @Slot(int)
    def password_format(self, index: int) -> None:
        """Match the generator bounds. No password is created on change."""
        self.count.setRange(15, 1024) if index else self.count.setRange(8, 64)
        self.count.setValue(48 if index else 16)
        self.rows["separator"].setVisible(index == 0)
        self.alphabet.setVisible(index != 0)
        self.clear_generated()

    @Slot(str)
    def suggest(self, path: str) -> None:
        """Suggest a unique file path. Never overwrite a manually edited name."""
        field = self.inputs["out"]
        if field.text() and field.text() != self.previous:
            return
        dest = path + ".xs3"
        if self.mode == "unseal" and path:
            p = Path(path)
            dest = str(p.with_name("opened-" + p.name.removesuffix(".xs3"))) if p.name else ""
        self.previous = dest if path else ""
        field.setText(self.previous)
        field.setCursorPosition(0)

    def commands(self) -> list[list[str]]:
        """Translate form values to checked CLI options. Exclude raw passwords."""

        def path(key: str) -> str:
            """Require a nonempty local name. The file adapter enforces permissions."""
            value = self.inputs[key].text()
            if not value:
                raise ValueError("Complete the required file selections.")
            return str(Path(value).absolute())

        def val(key: str) -> str:
            """Get one fixed choice. Does not read secret values."""
            return str(self.choices[key].currentData())

        if self.mode == "setup":
            base = Path(path("folder"))
            if not base.is_dir() or any(base.iterdir()):
                raise ValueError("Select a new, empty private folder.")
            owner = str(base / "owner")
            group = ["enroll-group", str(base / "team"), "--sign", owner, "--suite", val("suite")]
            for i in range(self.holder_count.value()):
                group.extend(["--member", val(f"method{i}") + "@" + val(f"expires{i}")])
            return [["sign-keygen", owner], group]
        if self.mode == "tools":
            cmd = val("tool")
            if cmd == "passkey-check":
                return [[cmd, path("descriptor"), "--method", val("provider")]]
            args = [cmd, path("src")]
            if cmd == "sign":
                args.extend([path("out"), "--sign", path("sign")])
            if cmd == "verify-signature":
                args.extend([path("signature"), "--trust", path("trust")])
            return [args]
        cmd = val("verify") if self.mode == "verify" else self.mode
        args = [cmd, path("src")]
        if cmd == "inspect":
            return [args]
        if self.mode != "verify":
            target = path("out")
            if Path(target).exists():
                raise ValueError("That output already exists. Choose a new name.")
            args.append(target)
        if cmd == "check":
            args.extend(["--original", path("original")])
        if cmd in ("seal", "migrate-file"):
            args.extend(
                ["--sign", path("sign"), "--suite", val("suite"), "--i-understand-no-recovery"]
            )
            if self.inputs["revocations"].text():
                args.extend(["--revocations", path("revocations")])
            if cmd == "migrate-file":
                args.extend(["--from", val("migration")])
                if self.inputs["digest"].text():
                    args.extend(["--digest-file", path("digest")])
                if (
                    not self.rows["source_context"].isHidden()
                    and self.inputs["source_context"].text()
                ):
                    args.append("--source-context=" + self.inputs["source_context"].text())
                if val("migration") != "export" and self.inputs["identity"].text():
                    args.extend(["--old-identity", path("identity")])
                if not self.flags["old"].isHidden() and self.flags["old"].isChecked():
                    args.append("--old-password")
        else:
            args.extend(["--trust", path("trust")])
        for opt, needed in (
            ("to", cmd in ("seal", "migrate-file")),
            ("key", cmd in ("unseal", "migrate-file", "check")),
        ):
            if needed:
                items = self.lists.get(opt, [])
                if not 2 <= len(items) <= 32:
                    raise ValueError("Select 2 to 32 keys. Use Add for keys from another folder.")
                for item in items:
                    args.extend(["--" + opt, item])
        if cmd in ("unseal", "migrate-file", "check"):
            if val("method") == "group":
                require(len(self.unlock_choices) == len(self.lists["key"]))
                for picker in self.unlock_choices:
                    args.extend(["--key-method", str(picker.currentData())])
            else:
                args.extend(["--method", val("method")])
        if cmd in ("seal", "migrate-file") and self.flags["factor"].isChecked():
            args.append("--passphrase")
        args.append("--context=" + self.inputs["context"].text())
        return [args]

    @Slot()
    def start(self) -> None:
        """Request consent before starting. No automatic retry on failure."""
        if self.job:
            return
        if self.mode == "password":
            words = self.choices["kind"].currentIndex() == 0
            n = self.count.value()
            groups = [k for k, item in self.flags.items() if item.isChecked()]
            if not words and not set(groups) - {"digits"}:
                self.status.setText("Include letters or symbols. Digits alone are too predictable.")
                return
            value = (
                generator.generate(words=n, separator=str(self.choices["separator"].currentData()))
                if words
                else generator.generate(n, groups=groups)
            )
            self.inputs["generated"].setText(value)
            self.inputs["generated"].setCursorPosition(0)
            self.secret_timer.start()
            self.status.setText("Generated locally. The result clears after 60 seconds.")
            return
        try:
            commands = self.commands()
        except (ValueError, OSError) as error:
            self.status.setText(
                str(error) if isinstance(error, ValueError) else "Check the selected paths."
            )
            return
        if self.mode in ("seal", "migrate-file"):
            if (
                QMessageBox.warning(
                    self,
                    "Confirm all keys",
                    cli.NOTICE,
                    QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
                    QMessageBox.StandardButton.Cancel,
                )
                != QMessageBox.StandardButton.Ok
            ):
                return
        self.launch(commands)

    @Slot()
    def self_test(self) -> None:
        """Use only temporary test keys. Does not contact or simulate an authenticator."""
        if self.job is None:
            self.test_running = True
            self.launch([["demo"]])

    def launch(self, commands: list[list[str]]) -> None:
        """Run a local command on the worker. No secret values in arguments."""
        self.status.setText("Working locally…")
        self.busy(True)
        job = Job(commands)
        self.job = job
        job.question.connect(self.ask)
        job.report.connect(self.status.setText)
        job.result.connect(self.done)
        job.finished.connect(self.idle)
        job.start()

    def busy(self, value: bool) -> None:
        """Prevent repeated operations. Does not stop the running worker."""
        for b in [self.viewport_area, self.go, self.test_button, *self.nav]:
            b.setEnabled(not value)

    @Slot(str)
    def ask(self, title: str) -> None:
        """Prompt in a masked field. No history or clipboard integration."""
        answer, ok = QInputDialog.getText(self, "XSIAR", title, QLineEdit.EchoMode.Password)
        if self.job:
            self.job.answers.put(answer if ok else None)

    @Slot(bool)
    def done(self, ok: bool) -> None:
        """Show operation-level results only. Does not identify a failing holder."""
        if self.test_running:
            self.test_running = False
            if not ok:
                self.status.setText("Self-test failed. Stop and check your installation.")
        elif not ok and self.mode == "setup":
            self.status.setText(
                "Setup incomplete. Keep any existing files separate. Retry in an empty folder with compatible methods."
            )
        elif self.mode == "tools" and self.choices["tool"].currentData() == "passkey-check":
            self.status.setText(
                "Passkey matches." if ok else "Passkey check did not complete or did not match."
            )
        elif not ok:
            self.status.setText("Operation failed. Check the inputs, credentials and destination.")
        elif self.mode == "setup":
            self.folder = Path(self.inputs["folder"].text()).absolute()
            self.group_suite = str(self.choices["suite"].currentData())
            self.methods = [
                str(self.choices[f"method{i}"].currentData())
                for i in range(self.holder_count.value())
            ]
            self.status.setText("Keys created. Select Protect a file to use this set.")
        elif self.mode in ("seal", "unseal"):
            self.status.setText("Saved a new copy. Your original is unchanged.")
        elif self.status.text() == "Working locally…":
            self.status.setText("Completed.")

    @Slot()
    def idle(self) -> None:
        """Allow another operation only after the worker exits."""
        if self.job:
            self.job.deleteLater()
        self.job = None
        self.busy(False)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Avoid interrupting a pending write or prompt."""
        if self.job:
            event.ignore()
        else:
            self.clear_generated()
            event.accept()


def main() -> int:
    """Launch the optional desktop. Does not initialize accounts or generate keys."""
    app = QApplication(sys.argv[:1])
    window = Window()
    window.show()
    return app.exec()
