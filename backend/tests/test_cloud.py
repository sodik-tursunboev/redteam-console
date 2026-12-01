"""Wave G cloud & container imports. Run: python tests/test_cloud.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import vulnmap  # noqa: E402
import webimport  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    ss = parsers.parse_scoutsuite(_s("scoutsuite_sample.json"))
    assert len(ss) == 2, ss                              # compliant (0 flagged) rule dropped
    s3 = next(f for f in ss if "s3" in f["name"])
    assert s3["severity"] == "high" and "2 resource" in s3["matched_at"]

    pw = parsers.parse_prowler(_s("prowler_sample.json"))
    assert len(pw) == 2, pw                              # PASS dropped
    assert pw[0]["severity"] == "critical" and pw[0]["host"] == "s3"

    tv = parsers.parse_trivy(_s("trivy_sample.json"))
    assert len(tv) == 2, tv
    zlib = next(v for v in tv if v["cve"] == "CVE-2022-37434")
    assert zlib["cvss"] == 9.8 and "zlib" in zlib["service"]

    # ingest -> findings + vulnerabilities, highest CVSS first
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.0.0.0/8"])
    assert webimport.ingest_scoutsuite(conn, eid, _s("scoutsuite_sample.json"))["findings_added"] == 2
    assert webimport.ingest_prowler(conn, eid, _s("prowler_sample.json"))["findings_added"] == 2
    assert vulnmap.ingest_trivy(conn, eid, _s("trivy_sample.json"))["vulns_added"] == 2
    ws = db.get_workspace(conn, eid)
    assert len(ws["vulnerabilities"]) == 2 and ws["vulnerabilities"][0]["cvss"] == 9.8
    assert sum(1 for f in ws["findings"] if f["tool"] in ("scoutsuite", "prowler")) == 4

    print("test_cloud: all passed")


if __name__ == "__main__":
    check()
