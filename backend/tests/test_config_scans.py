"""grype (image/SBOM) import + ssh-audit config review + scope exclusions at the runner.
Run: python tests/test_config_scans.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402
import vulnmap  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def refused(parse, text):
    try:
        out = parse(text)
    except parsers.BadOutput:
        return
    raise AssertionError(f"accepted as output: {out}")


def check():
    # grype: 3 CVEs (id-less match skipped); cvss from metrics, else severity fallback
    g = parsers.parse_grype(_s("grype_sample.json"))
    assert len(g) == 3, g
    by = {v["cve"]: v for v in g}
    assert by["CVE-2022-37434"]["cvss"] == 9.8 and by["CVE-2023-0286"]["cvss"] == 7.4
    assert by["CVE-2023-44487"]["cvss"] == 5.0                     # no cvss -> Medium fallback
    assert all(v["host"] == "acme/web:1.4" for v in g)             # image userInput
    assert by["CVE-2023-0286"]["service"] == "openssl 1.1.1k"
    assert parsers.parse_grype('{"source":{"target":"/srv/app"},"matches":[{"vulnerability":{"id":"CVE-1"},'
                               '"artifact":{"name":"x"}}]}')[0]["host"] == "/srv/app"   # dir scan -> string
    refused(parsers.parse_grype, "not json")   # a failed tool is not "0 findings"

    # ssh-audit: 4 fail notes (medium) + 1 warn (low) + 1 CVE (high); info notes ignored
    sa = parsers.parse_ssh_audit(_s("sshaudit_sample.json"))
    assert len(sa) == 6, sa
    assert sum(f["severity"] == "medium" for f in sa) == 4
    assert sum(f["severity"] == "low" for f in sa) == 1
    cve = next(f for f in sa if f["template"] == "CVE-2024-6387")
    assert cve["severity"] == "high" and cve["host"] == "10.10.10.5" and cve["matched_at"] == "OpenSSH_8.9p1"
    assert not any("chacha20" in f["name"] for f in sa)
    refused(parsers.parse_ssh_audit, "{}")
    refused(parsers.parse_ssh_audit, "junk")

    # storage
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.10.10.0/24", "!10.10.10.5"])
    assert vulnmap.ingest_grype(conn, eid, _s("grype_sample.json"))["vulns_added"] == 3
    assert len(db.get_workspace(conn, eid)["vulnerabilities"]) == 3

    # runner: ssh-audit in sample mode on an in-scope host
    eng = db.get_engagement(conn, eid)
    assert runner.run_tool(conn, eng, "sshaudit", "10.10.10.6", use_sample=True)["count"] == 6

    # an excluded host inside the included CIDR is refused, logged BLOCKED, writes nothing
    before = len(db.get_workspace(conn, eid)["findings"])
    try:
        runner.run_tool(conn, eng, "sshaudit", "10.10.10.5:22", use_sample=True)
        raise AssertionError("excluded host was NOT blocked")
    except runner.OutOfScope:
        pass
    assert len(db.get_workspace(conn, eid)["findings"]) == before
    assert db.get_timeline(conn, eid)[0]["kind"] == "BLOCKED"

    print("test_config_scans: all passed")


if __name__ == "__main__":
    check()
