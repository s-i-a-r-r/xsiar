"""Local SQLite archive of verified signed v3 packets. No secret keys or decryption."""

import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path

from .aead import LIMIT
from .api import verify
from .errors import fail, require
from .files import output, read, write
from .format import MAX_OVERHEAD
from .sign import HybridVerifyKey


def create(path: Path) -> None:
    """Create a private empty archive without replacing an existing file."""
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE packets (id INTEGER PRIMARY KEY, packet BLOB NOT NULL)")
        write(path, conn.serialize())


def run(
    path: Path,
    action: str,
    file: Path | None = None,
    index: int | None = None,
    trust: Sequence[HybridVerifyKey] = (),
    context: bytes = b"",
) -> str:
    """Archive or extract a bounded signed packet. A local vault is not tamper-proof."""
    if action == "init":
        create(path)
        return "Archive created."
    require(path.is_file() and not path.is_symlink())
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, LIMIT + MAX_OVERHEAD + 1024)
        if action == "list":
            return "\n".join(
                f"{int(row)}  {int(n)} bytes"
                for row, n in conn.execute("SELECT id,length(packet) FROM packets ORDER BY id")
            )
        if file is None:
            fail()
        if action == "add":
            packet = read(file, LIMIT + MAX_OVERHEAD)
            verify(packet, trust, context=context)
            with conn:
                result = conn.execute("INSERT INTO packets(packet) VALUES (?)", (packet,))
            return f"Saved item {result.lastrowid}."
        if action == "backup":
            with output(file) as out:
                out.write(conn.serialize())
            return "Archive copied."
        require(action == "get" and index is not None)
        item = conn.execute("SELECT packet FROM packets WHERE id=?", (index,)).fetchone()
        require(item is not None and isinstance(item[0], bytes))
        verify(item[0], trust, context=context)
        write(file, item[0])
        return "Signed packet exported."
