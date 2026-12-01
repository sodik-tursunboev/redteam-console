"""Web import glue: OpenAPI spec -> endpoints, ZAP/Burp report -> findings.

Pure ingest of operator-supplied export files — touches no target.
"""
from __future__ import annotations

import db
import parsers


def ingest_openapi(conn, eid: int, text: str) -> dict:
    eps = parsers.parse_openapi(text)
    for ep in eps:
        db.upsert_endpoint(conn, eid, ep)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"OpenAPI import: {len(eps)} endpoints")
    return {"endpoints_added": len(eps)}


def ingest_zap(conn, eid: int, text: str) -> dict:
    findings = parsers.parse_zap(text)
    for f in findings:
        db.add_finding(conn, eid, "zap", f)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"ZAP/Burp import: {len(findings)} findings")
    return {"findings_added": len(findings)}
