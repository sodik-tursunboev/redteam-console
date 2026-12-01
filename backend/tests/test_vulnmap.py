"""CVE correlator + vulnerabilities/loot storage. Run: python tests/test_vulnmap.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import vulnmap  # noqa: E402


def check():
    svcs = [
        {"host": "10.10.10.5", "port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.9p1"},
        {"host": "10.10.10.5", "port": 80, "proto": "tcp", "service": "http", "product": "nginx", "version": "1.18.0"},
        {"host": "10.10.10.5", "port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "8.0"},  # no CVE
    ]
    v = vulnmap.correlate(svcs)
    assert len(v) == 2, v
    cves = {x["cve"] for x in v}
    assert cves == {"CVE-2024-6387", "CVE-2021-23017"}, cves
    ssh = next(x for x in v if x["cve"] == "CVE-2024-6387")
    assert ssh["cvss"] == 8.1 and ssh["host"] == "10.10.10.5" and "OpenSSH" in ssh["service"]

    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.0.0.0/8"])
    for x in v:
        db.add_vulnerability(conn, eid, x)
    for x in v:
        db.add_vulnerability(conn, eid, x)      # re-correlate must not duplicate (upsert)
    conn.commit()
    ws = db.get_workspace(conn, eid)
    assert len(ws["vulnerabilities"]) == 2, ws["vulnerabilities"]
    cvss = [r["cvss"] for r in ws["vulnerabilities"]]
    assert cvss == sorted(cvss, reverse=True), cvss        # highest CVSS first

    # loot log
    db.add_loot(conn, eid, "webroot.zip", "10.10.10.5", "file", None, "from /var/www")
    ws = db.get_workspace(conn, eid)
    assert ws["loot"][0]["name"] == "webroot.zip" and ws["loot"][0]["kind"] == "file"

    print("test_vulnmap: all passed")


if __name__ == "__main__":
    check()
