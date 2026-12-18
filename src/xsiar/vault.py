"""Local SQLite archive of ciphertext. Record IDs, timing and sizes are public."""

import os
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from . import armour, box
from .errors import XsiarError


def _check(blob):
    if (
        not isinstance(blob, bytes)
        or not blob.startswith((box.MAGIC, armour.MAGIC))
        or len(blob) > box.MAX_PACKET
    ):
        raise XsiarError("Expected a small .xsa or .xsb container.")
    return blob


@contextmanager
def _new_database(output):
    """Keep failed backups and partially initialized databases out of the destination."""
    target = Path(output)
    if os.path.lexists(target):
        raise FileExistsError("Choose a new vault filename.")
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".xsiar-") as folder:
        stage = Path(folder) / "new.sqlite"
        fd = os.open(stage, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with closing(_connect(stage)) as db:
            yield db
            db.commit()
            if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise XsiarError("Vault integrity check failed.")
            db.execute("SELECT id,payload FROM packets LIMIT 0")
        with stage.open("r+b") as stream:
            os.fsync(stream.fileno())
        os.link(stage, target)


def init(path):
    with _new_database(path) as db:
        db.execute("CREATE TABLE packets(id INTEGER PRIMARY KEY, payload BLOB NOT NULL)")


def _connect(path):
    if Path(path).is_symlink() or not Path(path).is_file():
        raise XsiarError("Choose a trusted local vault file.")
    db = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=rw", uri=True)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, box.MAX_PACKET + 1024)
    except BaseException:
        db.close()
        raise
    return db


def add(path, packet):
    with closing(_connect(path)) as db, db:
        return db.execute(
            "INSERT INTO packets(payload) VALUES (?)", (_check(packet),)
        ).lastrowid


def get(path, index):
    with closing(_connect(path)) as db:
        row = db.execute("SELECT payload FROM packets WHERE id=?", (index,)).fetchone()
        if row is None:
            raise XsiarError("Unknown vault entry.")
        return _check(row[0])


def entries(path):
    with closing(_connect(path)) as db:
        yield from db.execute("SELECT id,length(payload) FROM packets ORDER BY id")


def backup(path, output):
    with closing(_connect(path)) as db, _new_database(output) as other:
        db.backup(other)
