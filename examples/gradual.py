"""A self-contained SQLite transition with no network, files, or production secrets."""

import sqlite3
from contextlib import closing
from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from xsiar import XsiarError, generate_secret, migrate, open_sealed, seal


def binding(number):
    return f"example/invoices/{number}/body".encode()


def upgrade(db, number, old, new):
    """Read one row from a trusted store. Never retry the old decoder on a bad new row."""
    ctx = binding(number)
    with db:
        row = db.execute(
            "SELECT legacy,current,version FROM demo WHERE id=?", (number,)
        ).fetchone()
        if row is None:
            raise XsiarError("Unknown row.")
        previous, packet, version = row
        if version == 1 and packet is None:
            packet = migrate(
                previous, source="aes-gcm", old_secret=old, key=new, source_context=ctx
            )
            changed = db.execute(
                "UPDATE demo SET current=?,version=2 WHERE id=? AND version=1 AND legacy=? AND current IS NULL",
                (packet, number, previous),
            )
            if changed.rowcount != 1:
                raise XsiarError("Concurrent change. Re-read the row.")
        elif version != 2 or packet is None:
            raise XsiarError("Unexpected record state.")
        return open_sealed(packet, key=new, context=ctx)


def demo():
    old, new = generate_secret(), generate_secret()
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(
            "CREATE TABLE demo(id INTEGER PRIMARY KEY,legacy BLOB,current BLOB,version INTEGER)"
        )
        for i in (1, 2):
            nonce = token_bytes(12)
            blob = nonce + AESGCM(old).encrypt(nonce, b"old example", binding(i))
            db.execute("INSERT INTO demo VALUES(?,?,NULL,1)", (i, blob))
        db.execute(
            "INSERT INTO demo VALUES(3,NULL,?,2)",
            (seal(b"new example", key=new, context=binding(3)),),
        )
        db.commit()
        for i in (1, 1, 3, 2):
            value = upgrade(db, i, old, new)
            assert value == (b"new example" if i == 3 else b"old example")
            print(
                "Read row",
                i,
                " | Remaining legacy rows",
                db.execute("SELECT count(*) FROM demo WHERE version=1").fetchone()[0],
            )
        db.execute("UPDATE demo SET current=? WHERE id=1", (b"damaged",))
        db.commit()
        try:
            upgrade(db, 1, old, new)
        except XsiarError:
            print("Damaged upgraded row rejected. No fallback.")
            return
        raise AssertionError("Downgrade accepted")


if __name__ == "__main__":
    demo()
