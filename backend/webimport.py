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


def _ingest_findings(conn, eid: int, findings: list[dict], tool: str, label: str) -> dict:
    for f in findings:
        db.add_finding(conn, eid, tool, f)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"{label}: {len(findings)} findings")
    return {"findings_added": len(findings)}


def ingest_zap(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_zap(text), "zap", "ZAP/Burp import")


def ingest_ldapdomaindump(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_ldapdomaindump(text), "ldapdomaindump", "ldapdomaindump import")


def ingest_pingcastle(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_pingcastle(text), "pingcastle", "PingCastle import")


def ingest_hashcat(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_hashcat_potfile(text), "hashcat", "hashcat potfile import")


def ingest_scoutsuite(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_scoutsuite(text), "scoutsuite", "ScoutSuite import")


def ingest_prowler(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_prowler(text), "prowler", "Prowler import")
