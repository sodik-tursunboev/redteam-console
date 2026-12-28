"""Wave E: Nessus import, MITRE ATT&CK map, exec summary. Run: python tests/test_vulnmgmt.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import attack_map  # noqa: E402
import db  # noqa: E402
import parsers  # noqa: E402
import report  # noqa: E402
import vulnmap  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    nv = parsers.parse_nessus(_s("nessus_sample.nessus"))
    assert len(nv) == 3, nv                               # info item (severity 0) dropped
    zerologon = next(v for v in nv if v["cve"] == "CVE-2020-1472")
    assert zerologon["cvss"] == 10.0 and zerologon["host"] == "10.10.10.12"
    assert any(v["cve"].startswith("NESSUS-") for v in nv)   # item without a CVE gets a plugin id

    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.10.10.0/24"])
    assert vulnmap.ingest_nessus(conn, eid, _s("nessus_sample.nessus"))["vulns_added"] == 3

    # correlate on top: CVE-2024-6387 is in both -> merged by (cve, host), not duplicated
    for v in vulnmap.correlate([{"host": "10.10.10.5", "port": 22, "proto": "tcp",
                                 "product": "OpenSSH", "version": "8.9p1"}]):
        db.add_vulnerability(conn, eid, v)
    conn.commit()
    ws = db.get_workspace(conn, eid)
    assert sum(1 for v in ws["vulnerabilities"] if v["cve"] == "CVE-2024-6387") == 1, "cve duplicated"
    assert ws["vulnerabilities"][0]["cvss"] == 10.0        # Zerologon first (CVSS desc)

    # ATT&CK mapping from findings + edges + persistence
    db.add_finding(conn, eid, "netexec", {"name": "valid credential: acme\\alice", "severity": "high"})
    db.add_finding(conn, eid, "sharphound", {"name": "Kerberoastable: svc", "severity": "medium"})
    conn.commit()
    tech = attack_map.observed(db.get_workspace(conn, eid),
                               [("A", "ACME", "DCSync"), ("B", "DC", "AllowedToAct")],
                               {"items": [{"id": 1, "mechanism": "scheduled task"}]})
    ids = {t["id"] for t in tech}
    assert "T1558.003" in ids   # kerberoast
    assert "T1078" in ids       # valid accounts
    assert "T1003.006" in ids   # dcsync edge
    assert "T1098" in ids       # rbcd edge
    assert "T1053" in ids       # persistence

    # executive summary: a critical-CVSS vuln -> Critical rating
    html = report.render_html(db.get_engagement(conn, eid), db.get_workspace(conn, eid),
                              db.get_timeline(conn, eid), "now", [], {"items": [], "outstanding": 0}, tech)
    assert "Overall risk: Critical" in html
    assert "MITRE ATT&amp;CK coverage" in html and "T1558.003" in html

    print("test_vulnmgmt: all passed")


if __name__ == "__main__":
    check()
