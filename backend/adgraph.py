"""AD graph glue: ingest SharpHound data into the workspace graph and compute
attack paths from owned principals to high-value targets.

Ingest is pure analysis of operator-exported data — it touches no targets, so
there is no scope gate here (unlike runner.run_tool).
"""
from __future__ import annotations

import attackpaths
import db
import parsers


def ingest(conn, eid: int, json_text: str) -> dict:
    g = parsers.parse_sharphound(json_text)
    with conn.transaction():
        for n in g["nodes"]:
            db.upsert_graph_node(conn, eid, n)
        for e in g["edges"]:
            db.add_graph_edge(conn, eid, e["src"], e["dst"], e["etype"])
        db.link_owned_from_creds(conn, eid)
        _ad_findings(conn, eid, g)
        counts = db.get_graph_counts(conn, eid)
        db.add_event(conn, eid, "INFO",
                     f"AD ingest: {counts['nodes']} nodes, {counts['edges']} edges, "
                     f"{counts['owned']} owned, {counts['high_value']} high-value")
    return counts


def _ad_findings(conn, eid: int, g: dict) -> None:
    """Surface Kerberoast (SPN users), DCSync and RBCD as findings. Idempotent."""
    have = {r["name"] for r in conn.execute(
        "SELECT name FROM findings WHERE engagement_id=? AND tool='sharphound'", (eid,))}

    def add(name, severity, detail):
        if name not in have:
            db.add_finding(conn, eid, "sharphound",
                           {"name": name, "severity": severity, "host": None,
                            "matched_at": detail, "template": None})
            have.add(name)

    for n in g["nodes"]:
        if n["ntype"] == "User" and (n.get("props") or {}).get("spn"):
            add(f"Kerberoastable: {n['name']}", "medium", "has SPN — request a ticket and crack offline")
    for e in g["edges"]:
        if e["etype"] == "DCSync":
            add(f"DCSync: {e['src']}", "critical",
                f"can replicate {e['dst']} — dump all hashes incl. krbtgt")
        elif e["etype"] == "AllowedToAct":
            add(f"RBCD: {e['src']} -> {e['dst']}", "high",
                "resource-based constrained delegation — take over the computer")


def ingest_certipy(conn, eid: int, json_text: str) -> dict:
    """Ingest certipy ADCS findings: add ESC attack edges + critical findings."""
    g = parsers.parse_certipy(json_text)
    with conn.transaction():
        for e in g["edges"]:
            db.add_graph_edge(conn, eid, e["src"], e["dst"], e["etype"])
        for f in g["findings"]:
            db.add_finding(conn, eid, "certipy", f)
        db.add_event(conn, eid, "INFO",
                     f"ADCS ingest: {len(g['edges'])} ESC edges, {len(g['findings'])} findings")
    return {"edges_added": len(g["edges"]), "findings_added": len(g["findings"]),
            "graph": db.get_graph_counts(conn, eid)}


def attack_paths(conn, eid: int, max_depth: int = 6) -> list[dict]:
    edges = db.get_graph_edges(conn, eid)
    owned = db.get_graph_names(conn, eid, "owned")
    high_value = db.get_graph_names(conn, eid, "high_value")
    return attackpaths.find_paths(edges, owned, high_value, max_depth)
