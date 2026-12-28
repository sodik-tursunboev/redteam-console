"""Correlate discovered services against a small built-in known-CVE map.

Pure: takes flat service dicts, returns vulnerability dicts. A tiny, offline
stand-in for searchsploit / an NVD feed.
# ponytail: a handful of products by exact name. Real correlation needs CPE matching and
#           a full feed — that arrives with the Nessus/searchsploit ingest (Wave E).
"""
from __future__ import annotations

import re

import db
import parsers

# product + the one affected version, or the first affected and the first fixed one
# -> known CVE. The shipped nmap sample hits two of these; extend freely.
KNOWN = [
    {"product": "OpenSSH",     "since": "8.5", "fixed": "9.8", "cve": "CVE-2024-6387",  "cvss": 8.1, "title": "regreSSHion — OpenSSH unauth RCE"},
    {"product": "nginx",       "since": "0.6.18", "fixed": "1.20.1", "cve": "CVE-2021-23017", "cvss": 7.7, "title": "nginx resolver off-by-one"},
    {"product": "Apache httpd", "version": "2.4.49", "cve": "CVE-2021-41773", "cvss": 9.8, "title": "Apache path traversal → RCE"},
    {"product": "vsftpd",      "version": "2.3.4",  "cve": "CVE-2011-2523",  "cvss": 9.8, "title": "vsftpd 2.3.4 backdoor"},
    {"product": "ProFTPD",     "version": "1.3.5",  "cve": "CVE-2015-3306",  "cvss": 10.0, "title": "ProFTPD mod_copy RCE"},
    {"product": "Exim smtpd",  "since": "4.87", "fixed": "4.92", "cve": "CVE-2019-10149", "cvss": 9.8, "title": "Exim RCE (Return of the WIZard)"},
]


def _norm(s: str | None) -> str:
    return (s or "").strip().lower()


def _ver(s: str) -> tuple[int, ...]:
    """The leading numbers, compared as numbers: 8.9p1 -> (8, 9), and 2.4.10 comes after 2.4.9."""
    m = re.match(r"\d{1,6}(?:\.\d{1,6})*", s)
    return tuple(int(x) for x in m[0].split(".")) if m else ()


def _affected(known: dict, version: str) -> bool:
    if "version" in known:
        return version == known["version"]
    return bool(_ver(version)) and _ver(known["since"]) <= _ver(version) < _ver(known["fixed"])


def correlate(services: list[dict]) -> list[dict]:
    """services: [{host, port, proto, service, product, version}] -> vulnerability dicts.

    nmap adds the distribution's build ("8.9p1 Ubuntu 3ubuntu0.6"). Distributions fix a hole
    without changing the version in front, so such a match says that it needs a check."""
    out = []
    for s in services:
        version, _, build = _norm(s.get("version")).partition(" ")
        for hit in KNOWN:
            if _norm(s.get("product")) == _norm(hit["product"]) and _affected(hit, version):
                out.append({
                    "cve": hit["cve"], "cvss": hit["cvss"],
                    "title": hit["title"] + (" (distribution build, may be patched: check the package)" if build else ""),
                    "host": s.get("host"),
                    "service": f"{s.get('port')}/{s.get('proto')} {s.get('product')} {s.get('version')}".strip(),
                })
    return out


def _store(conn, eid: int, vulns: list[dict], label: str) -> dict:
    with conn.transaction():  # an import that fails halfway leaves nothing behind
        for v in vulns:
            db.add_vulnerability(conn, eid, v)
        db.add_event(conn, eid, "INFO", f"{label} import: {len(vulns)} vulnerabilities")
    return {"vulns_added": len(vulns)}


def ingest_nessus(conn, eid: int, text: str) -> dict:
    """Import a Nessus .nessus scan into the vulnerabilities table."""
    return _store(conn, eid, parsers.parse_nessus(text), "Nessus")


def ingest_trivy(conn, eid: int, text: str) -> dict:
    """Import a Trivy image/IaC scan into the vulnerabilities table."""
    return _store(conn, eid, parsers.parse_trivy(text), "Trivy")


def ingest_grype(conn, eid: int, text: str) -> dict:
    """Import a grype image/SBOM scan into the vulnerabilities table."""
    return _store(conn, eid, parsers.parse_grype(text), "grype")
