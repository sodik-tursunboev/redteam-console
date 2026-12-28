"""What the report may claim: no demo data as evidence, no "low" without a look, no captured account as a
proven one, no "no paths" when files are missing. Run: python tests/test_parse_report.py (from backend/)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import adgraph  # noqa: E402
import app  # noqa: E402
import credimport  # noqa: E402
import db  # noqa: E402

LOGIN = {"user": "ann", "domain": "acme.test", "host": "10.0.0.5", "protocol": "smb", "admin": True}


def _with_app(fn):
    keep, app.conn = app.conn, db.connect(":memory:")
    try:
        fn(app.conn, db.create_engagement(app.conn, "e", ["10.0.0.0/24"]))
    finally:
        app.conn = keep


def _report(eid):
    return app.engagement_report(eid).body.decode()


def check_demo_data_is_said():
    def run(conn, eid):
        assert "demo data" not in _report(eid)
        assert app.export_csv(eid).headers["content-disposition"].endswith(f"findings-{eid}.csv")
        app.run(eid, app.RunReq(tool="nmap", target="10.0.0.5", use_sample=True))
        assert "contains bundled demo data (1 sample run(s)" in _report(eid)
        app.ingest_ad(eid, app.IngestReq(kind="zap", source="sample"))
        page = _report(eid)
        assert "contains bundled demo data (2 sample run(s)" in page
        assert page.index("demo data") < page.index("Executive summary")
        assert "with-demo-data" in app.export_csv(eid).headers["content-disposition"]
    _with_app(run)


def check_risk_needs_a_look():
    def run(conn, eid):
        assert "Overall risk: Not assessed" in _report(eid)
        db.add_vulnerability(conn, eid, {"cve": "CVE-1", "cvss": 5.0, "title": "t", "host": "h", "service": "s"})
        assert "Overall risk: Medium" in _report(eid)
    _with_app(run)


def check_only_a_login_is_validated():
    def run(conn, eid):
        db.add_credential(conn, eid, LOGIN, "netexec")
        credimport.ingest_responder(conn, eid, "[SMB] NTLMv2-SSP Username : ACME\\bob\n")
        credimport.ingest_secretsdump(conn, eid, f"acme.test\\eve:1105:{'a' * 32}:{'b' * 32}:::\n")
        page = _report(eid)
        assert "<b>1</b> validated credential(s), <b>2</b> captured or dumped" in page
        assert "captured, not tested" in page and "dumped, not tested" in page and "ADMIN" in page
    _with_app(run)


def check_missing_ad_files_are_said():
    def run(conn, eid):
        db.add_credential(conn, eid, LOGIN, "netexec")
        adgraph.ingest(conn, eid, json.dumps({"meta": {"type": "groups"}, "data": [
            {"ObjectIdentifier": "S-1-5-21-1-2-3-512", "Properties": {"name": "DOMAIN ADMINS@ACME.TEST"},
             "Members": [{"ObjectIdentifier": "S-1-5-21-1-2-3-1104"}]}]}))
        assert "This may be incomplete:</b> 1 linked AD object" in _report(eid)
        assert app.attack_paths(eid)["unnamed"] == 1
    _with_app(run)


def check_a_text_port_stays_text():
    def run(conn, eid):
        hid = db.upsert_host(conn, eid, "10.0.0.5", [])
        conn.execute("INSERT INTO services(host_id, port, proto) VALUES (?, '<img src=x>', 'tcp')", (hid,))
        page = _report(eid)
        assert "<img" not in page and "&lt;img" in page
        assert 'http-equiv="Content-Security-Policy"' in page   # a saved copy has no response header
    _with_app(run)


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_report: all passed")


if __name__ == "__main__":
    check()
