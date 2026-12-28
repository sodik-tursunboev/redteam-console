"""Credential imports: secretsdump / Responder output -> credentials.

Identity only. The parsers discard every hash and password; this layer stores
which account was captured, never the secret. See parsers.parse_secretsdump /
parse_responder.
"""
from __future__ import annotations

import db
import parsers


def _store(conn, eid: int, creds: list[dict], tool: str, label: str) -> dict:
    with conn.transaction():  # an import that fails halfway leaves nothing behind
        for c in creds:
            db.add_credential(conn, eid, c, tool)
        db.add_event(conn, eid, "INFO", f"{label}: {len(creds)} accounts (identity only — no hashes/passwords stored)")
    return {"credentials_added": len(creds)}


def ingest_secretsdump(conn, eid: int, text: str) -> dict:
    return _store(conn, eid, parsers.parse_secretsdump(text), "secretsdump", "secretsdump import")


def ingest_responder(conn, eid: int, text: str) -> dict:
    return _store(conn, eid, parsers.parse_responder(text), "responder", "Responder import")
