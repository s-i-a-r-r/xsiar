"""Run against an in-memory database. Never use temporary identities with persistent data."""

import sqlite3
from contextlib import closing

from xsiar.lifecycle import issue
from xsiar.xcqe import Binding, Reader, Writer, generate_keypair, generate_signing_key


def main() -> None:
    """Store one encrypted BLOB. No persistent secrets or database credentials."""
    signer = generate_signing_key()
    keys = [generate_keypair() for _ in range(3)]
    public = [issue(key.public_key(), signer, f"Holder {i}") for i, key in enumerate(keys)]
    writer = Writer(signer, public, [signer.public_key()])
    reader = Reader(keys, [signer.public_key()])
    location = Binding("demo", "invoices", "42", "memo", 1)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, memo BLOB NOT NULL)")
        db.execute("INSERT INTO invoices VALUES (?,?)", (42, writer.seal(b"demo memo", location)))
        packet = db.execute("SELECT memo FROM invoices WHERE id=?", (42,)).fetchone()[0]
        if reader.open(packet, location) != b"demo memo":
            raise RuntimeError("Example failed")
        print("Signed database record verified with all three keys.")


if __name__ == "__main__":
    main()
