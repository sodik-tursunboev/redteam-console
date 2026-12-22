"""Correlate discovered services against a small built-in known-CVE map.

Pure: takes flat service dicts, returns vulnerability dicts. A tiny, offline
stand-in for searchsploit / an NVD feed.
# ponytail: exact product+version match. Real correlation needs CPE matching and
#           version ranges — that arrives with the Nessus/searchsploit ingest (Wave E).
"""
from __future__ import annotations

import db
import parsers

# (product, version) -> known CVE. Versions match the shipped nmap sample so the
# demo shows hits; extend freely.
KNOWN = [
    {"product": "OpenSSH",     "version": "8.9p1",  "cve": "CVE-2024-6387",  "cvss": 8.1, "title": "regreSSHion — OpenSSH unauth RCE"},
    {"product": "nginx",       "version": "1.18.0", "cve": "CVE-2021-23017", "cvss": 7.7, "title": "nginx resolver off-by-one"},
    {"product": "Apache httpd", "version": "2.4.49", "cve": "CVE-2021-41773", "cvss": 9.8, "title": "Apache path traversal → RCE"},
    {"product": "vsftpd",      "version": "2.3.4",  "cve": "CVE-2011-2523",  "cvss": 9.8, "title": "vsftpd 2.3.4 backdoor"},
    {"product": "ProFTPD",     "version": "1.3.5",  "cve": "CVE-2015-3306",  "cvss": 10.0, "title": "ProFTPD mod_copy RCE"},
    {"product": "Exim smtpd",  "version": "4.87",   "cve": "CVE-2019-10149", "cvss": 9.8, "title": "Exim RCE (Return of the WIZard)"},
]


def _norm(s: str | None) -> str:
    return (s or "").strip().lower()


def correlate(services: list[dict]) -> list[dict]:
    """services: [{host, port, proto, service, product, version}] -> vulnerability dicts."""
    idx = {(_norm(k["product"]), _norm(k["version"])): k for k in KNOWN}
    out = []
    for s in services:
        hit = idx.get((_norm(s.get("product")), _norm(s.get("version"))))
        if hit:
            out.append({
                "cve": hit["cve"], "cvss": hit["cvss"], "title": hit["title"],
                "host": s.get("host"),
                "service": f"{s.get('port')}/{s.get('proto')} {s.get('product')} {s.get('version')}".strip(),
            })
    return out


def ingest_nessus(conn, eid: int, text: str) -> dict:
    """Import a Nessus .nessus scan into the vulnerabilities table."""
    vulns = parsers.parse_nessus(text)
    for v in vulns:
        db.add_vulnerability(conn, eid, v)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"Nessus import: {len(vulns)} vulnerabilities")
    return {"vulns_added": len(vulns)}


def ingest_trivy(conn, eid: int, text: str) -> dict:
    """Import a Trivy image/IaC scan into the vulnerabilities table."""
    vulns = parsers.parse_trivy(text)
    for v in vulns:
        db.add_vulnerability(conn, eid, v)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"Trivy import: {len(vulns)} vulnerabilities")
    return {"vulns_added": len(vulns)}


def ingest_grype(conn, eid: int, text: str) -> dict:
    """Import a grype image/SBOM scan into the vulnerabilities table."""
    vulns = parsers.parse_grype(text)
    for v in vulns:
        db.add_vulnerability(conn, eid, v)
    conn.commit()
    db.add_event(conn, eid, "INFO", f"grype import: {len(vulns)} vulnerabilities")
    return {"vulns_added": len(vulns)}
