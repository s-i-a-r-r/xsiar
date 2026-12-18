"""Disposable field-encryption demonstration. No persistent keys or data."""

import json
import sqlite3
from contextlib import closing

from xsiar import xcqe


def binding(tenant: str, row_id: int, version: int) -> bytes:
    # Rebuild from the authorized request and trusted version, not the encrypted row.
    return json.dumps(
        ["billing-v1", tenant, "invoices", row_id, "memo", version],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")


def store(db, recipients, tenant, row_id, version, memo):
    parts = xcqe.encrypt_record(memo, recipients, context=binding(tenant, row_id, version))
    with db:
        db.execute(
            "INSERT INTO invoices VALUES (?, ?, ?, ?, ?, ?)",
            (tenant, row_id, version, *parts),
        )


def read(db, keys, tenant, row_id, version):
    pair = db.execute(
        "SELECT p1, p3 FROM invoices WHERE tenant=? AND id=? AND revision=?",
        (tenant, row_id, version),
    ).fetchone()
    if pair is None:
        raise LookupError("Missing invoice")
    return xcqe.decrypt_record(pair, keys, context=binding(tenant, row_id, version))


def main():
    keys = [xcqe.generate_key() for _ in range(3)]
    recipients = [k.public_key() for k in keys]
    with closing(sqlite3.connect(":memory:")) as db:
        # Three columns demonstrate the API. They share a failure domain.
        db.execute(
            "CREATE TABLE invoices (tenant TEXT, id INTEGER, revision INTEGER,"
            "p1 BLOB, p2 BLOB, p3 BLOB, PRIMARY KEY(tenant,id,revision))"
        )
        data = b"example invoice memo"
        store(db, recipients, "demo", 7, 1, data)
        if read(db, keys[1:], "demo", 7, 1) != data:
            raise RuntimeError("Mismatch")
        db.execute("UPDATE invoices SET id=8 WHERE id=7")
        try:
            read(db, keys[1:], "demo", 8, 1)
        except xcqe.XsiarError:
            print("Verified SQLite field and rejected a row substitution.")
        else:
            raise RuntimeError("Substitution accepted")


if __name__ == "__main__":
    main()
