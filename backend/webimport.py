"""Web import glue: OpenAPI spec -> endpoints, ZAP/Burp report -> findings.

Pure ingest of operator-supplied export files — touches no target.
"""
from __future__ import annotations

import db
import parsers


def ingest_openapi(conn, eid: int, text: str) -> dict:
    eps = parsers.parse_openapi(text)
    with conn.transaction():
        for ep in eps:
            db.upsert_endpoint(conn, eid, ep)
        db.add_event(conn, eid, "INFO", f"OpenAPI import: {len(eps)} endpoints")
    return {"endpoints_added": len(eps)}


def store_findings(conn, eid: int, tool: str, findings: list[dict]) -> int:
    """Store what the workspace does not hold yet and return how many that were. The same scan twice
    must not double the numbers in the report."""
    known = {tuple(r) for r in conn.execute(
        "SELECT name, severity, host, detail, template FROM findings WHERE engagement_id=? AND tool=?", (eid, tool))}
    new = 0
    for f in findings:
        row = tuple(f.get(k) for k in ("name", "severity", "host", "matched_at", "template"))
        if row not in known:
            known.add(row)
            db.add_finding(conn, eid, tool, f)
            new += 1
    return new


def known_note(found: int, new: int) -> str:
    return f" ({found - new} already known)" if new < found else ""


def ingest_findings(conn, eid: int, findings: list[dict], tool: str, label: str) -> dict:
    with conn.transaction():  # an import that fails halfway leaves nothing behind
        new = store_findings(conn, eid, tool, findings)
        db.add_event(conn, eid, "INFO", f"{label}: {len(findings)} findings{known_note(len(findings), new)}")
    return {"findings_added": new}


def ingest_zap(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_zap(text), "zap", "ZAP/Burp import")


def ingest_ldapdomaindump(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_ldapdomaindump(text), "ldapdomaindump", "ldapdomaindump import")


def ingest_pingcastle(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_pingcastle(text), "pingcastle", "PingCastle import")


def ingest_hashcat(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_hashcat_potfile(text), "hashcat", "hashcat potfile import")


def ingest_scoutsuite(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_scoutsuite(text), "scoutsuite", "ScoutSuite import")


def ingest_prowler(conn, eid: int, text: str) -> dict:
    return ingest_findings(conn, eid, parsers.parse_prowler(text), "prowler", "Prowler import")
