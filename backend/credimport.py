"""Credential imports: secretsdump / Responder output -> credentials.

Identity only. The parsers discard every hash and password; this layer stores
which account was captured, never the secret. See parsers.parse_secretsdump /
parse_responder.
"""
from __future__ import annotations

import db
import parsers


def _store(conn, eid: int, creds: list[dict], tool: str, label: str) -> dict:
    n = 0
    for c in creds:
        if c.get("valid"):
            db.add_credential(conn, eid, c, tool)
            n += 1
    conn.commit()
    db.add_event(conn, eid, "INFO", f"{label}: {n} accounts (identity only — no hashes/passwords stored)")
    return {"credentials_added": n}


def ingest_secretsdump(conn, eid: int, text: str) -> dict:
    return _store(conn, eid, parsers.parse_secretsdump(text), "secretsdump", "secretsdump import")


def ingest_responder(conn, eid: int, text: str) -> dict:
    return _store(conn, eid, parsers.parse_responder(text), "responder", "Responder import")
