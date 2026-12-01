"""End-to-end backend smoke (no HTTP, no real tools). Run: python tests/test_smoke.py.

Proves the whole loop: create engagement -> scope gate -> run (sample) ->
workspace + timeline populated, and that an out-of-scope target is refused.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import runner  # noqa: E402
import vulnmap  # noqa: E402


def check():
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "lab", ["10.10.10.0/24", "*.acme.test"])
    eng = db.get_engagement(conn, eid)

    # in-scope nmap (sample mode) -> hosts/services land
    r1 = runner.run_tool(conn, eng, "nmap", "10.10.10.5", use_sample=True)
    assert r1["count"] == 2 and r1["source"] == "sample", r1

    # in-scope nuclei (sample mode) -> findings land
    r2 = runner.run_tool(conn, eng, "nuclei", "http://web.acme.test", use_sample=True)
    assert r2["count"] == 3, r2

    # in-scope ffuf (sample mode) -> path findings land
    r3 = runner.run_tool(conn, eng, "ffuf", "http://web.acme.test", use_sample=True)
    assert r3["count"] == 5, r3

    # Foothold: netexec credential test (sample mode). The provided password
    # must never surface in the workspace or the timeline.
    r4 = runner.run_tool(conn, eng, "netexec", "10.10.10.12", use_sample=True,
                         creds="alice:TELLTALE_SECRET_123", protocol="smb")
    assert r4["count"] >= 1, r4

    ws = db.get_workspace(conn, eid)
    assert len(ws["hosts"]) == 2, ws["hosts"]
    assert any(s["port"] == 445 for h in ws["hosts"] for s in h["services"])
    assert ws["findings"][0]["severity"] == "critical", ws["findings"]  # most-severe first
    assert any(f["tool"] == "ffuf" for f in ws["findings"])
    assert any(c["admin"] for c in ws["credentials"]), ws["credentials"]

    # CVE correlation over discovered services (OpenSSH 8.9p1 + nginx 1.18.0 from nmap sample)
    for v in vulnmap.correlate(db.get_services(conn, eid)):
        db.add_vulnerability(conn, eid, v)
    conn.commit()
    ws = db.get_workspace(conn, eid)
    assert any(x["cve"] == "CVE-2024-6387" for x in ws["vulnerabilities"]), ws["vulnerabilities"]

    # out-of-scope target is refused and leaves no data, but IS logged
    try:
        runner.run_tool(conn, eng, "nmap", "8.8.8.8", use_sample=True)
        raise AssertionError("out-of-scope target was NOT blocked")
    except runner.OutOfScope:
        pass
    assert len(db.get_workspace(conn, eid)["hosts"]) == 2  # unchanged

    tl = db.get_timeline(conn, eid)
    kinds = [e["kind"] for e in tl]
    assert "BLOCKED" in kinds and kinds.count("RUN") == 4, kinds

    # no password — provided or from the sample — may appear anywhere
    import json
    blob = json.dumps(ws) + json.dumps(tl)
    for secret in ("TELLTALE_SECRET_123", "Password1", "Welcome1"):
        assert secret not in blob, f"password leaked: {secret}"

    # the report renders from the live workspace (incl. validated credentials)
    import report
    html = report.render_html(eng, ws, tl, "now")
    assert "lab" in html and "Apache 2.4.49 Path Traversal" in html
    assert "alice" in html  # validated credential is shown
    for secret in ("TELLTALE_SECRET_123", "Password1", "Welcome1"):
        assert secret not in html, f"password leaked into report: {secret}"

    print("test_smoke: all passed")


if __name__ == "__main__":
    check()
