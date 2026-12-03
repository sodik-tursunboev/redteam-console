"""Post-exploitation orchestration glue (Phase 9 — DOCUMENT ONLY).

The console never launches exploitation or generates payloads. It ingests the
operator's OWN tool output, after the fact, for situational awareness:

  - linpeas / winpeas enumeration -> local privilege-escalation lead findings
  - Sliver / C2 session export     -> findings documenting active footholds
  - Metasploit loot export         -> loot references (no secret content stored)

Pure ingest of operator-supplied files: touches no target, so no scope gate.
Parsing lives in parsers.py; this layer only stores. See docs/ROADMAP.md Phase 9.
"""
from __future__ import annotations

import db
import parsers


def _ingest_findings(conn, eid: int, findings: list[dict], tool: str, label: str) -> dict:
    for f in findings:
        db.add_finding(conn, eid, tool, f)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"{label}: {len(findings)} findings")
    return {"findings_added": len(findings)}


def ingest_linpeas(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_linpeas(text), "linpeas",
                            "linpeas/winpeas import")


def ingest_sliver(conn, eid: int, text: str) -> dict:
    return _ingest_findings(conn, eid, parsers.parse_sliver_sessions(text), "sliver",
                            "C2 session import")


def ingest_msfloot(conn, eid: int, text: str) -> dict:
    """Metasploit loot export -> loot references. Stores a name/host/path, never
    the captured content (e.g. a SAM hive is noted, its hashes are not extracted)."""
    items = parsers.parse_msf_loot(text)
    for it in items:
        db.add_loot(conn, eid, it["name"], it.get("host"), it.get("kind"), None, it.get("notes"))
    conn.commit()
    db.add_event(conn, eid, "INFO", f"Metasploit loot import: {len(items)} items (references only)")
    return {"loot_added": len(items)}
