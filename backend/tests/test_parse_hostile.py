"""Hostile and broken tool output must not reach the page as markup, invent results, hide results or
stop the console. Run: python tests/test_parse_hostile.py (from backend/)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import report  # noqa: E402
import vulnmap  # noqa: E402


def _engagement():
    conn = db.connect(":memory:")
    return conn, db.create_engagement(conn, "e", ["10.0.0.0/8"])


def check_cvss_is_a_number():
    """An imported score of text or infinity used to be stored as it was: markup in the page, and a
    workspace and report that failed to open from then on."""
    conn, eid = _engagement()
    for bad in ("<img src=x onerror=alert(1)>", "Infinity", 1e999, -1, 11, True, [9], {"a": 1}):
        trivy = {"Results": [{"Target": "t", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "CVSS": {"nvd": {"V3Score": bad}}}]}]}
        grype = {"matches": [{"vulnerability": {"id": "CVE-2", "cvss": [{"metrics": {"baseScore": bad}}]}}]}
        vulnmap.ingest_trivy(conn, eid, json.dumps(trivy))
        vulnmap.ingest_grype(conn, eid, json.dumps(grype))
        ws = db.get_workspace(conn, eid)
        assert all(v["cvss"] in (None, 1.0) for v in ws["vulnerabilities"]), (bad, ws["vulnerabilities"])
        json.dumps(ws, allow_nan=False)
        report.render_html(db.get_engagement(conn, eid), ws, [], "now")
    nessus = ('<NessusClientData_v2><Report><ReportHost name="h"><ReportItem severity="4" pluginID="1" pluginName="n">'
              '<cve>CVE-3</cve><cvss3_base_score>inf</cvss3_base_score><cvss_base_score>7.5</cvss_base_score>'
              '</ReportItem></ReportHost></Report></NessusClientData_v2>')
    assert parsers.parse_nessus(nessus)[0]["cvss"] == 7.5


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_hostile: all passed")


if __name__ == "__main__":
    check()
