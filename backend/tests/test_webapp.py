"""Wave D web tools + WRITE-approval workflow. Run: python tests/test_webapp.py."""
import os
import sys
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    fx = parsers.parse_feroxbuster(_s("feroxbuster_sample.jsonl"))
    assert len(fx) == 4, fx                          # statistics line dropped
    assert fx[0]["host"] == "web.acme.test"

    wp = parsers.parse_wpscan(_s("wpscan_sample.json"))
    assert len(wp) == 3, wp                          # core vuln + plugin vuln + users
    assert sum(1 for f in wp if f["severity"] == "high") == 2

    sq = parsers.parse_sqlmap(_s("sqlmap_sample.txt"))
    assert len(sq) == 2, sq                          # one per injectable parameter
    assert all(f["severity"] == "high" and f["template"] == "SQLi" for f in sq)
    assert any("'id'" in f["name"] for f in sq)

    dx = parsers.parse_dalfox(_s("dalfox_sample.jsonl"))
    assert len(dx) == 2 and dx[0]["severity"] == "high" and dx[0]["host"] == "web.acme.test", dx

    # --- WRITE approval workflow ---
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["*.acme.test"])
    eng = db.get_engagement(conn, eid)

    # sample mode: no approval needed (replays saved output)
    assert runner.run_tool(conn, eng, "sqlmap", "http://web.acme.test", use_sample=True)["count"] == 2

    # live write WITHOUT approval -> refused
    try:
        runner.run_tool(conn, eng, "sqlmap", "http://web.acme.test", use_sample=False)
        raise AssertionError("live write ran without approval")
    except runner.NeedsApproval:
        pass

    # live write WITH approval -> passes the gate, and so does a READ tool without one. The binary is
    # taken as missing: a live run then says so, it never answers with the sample
    findings = len(db.get_workspace(conn, eid)["findings"])
    real, runner.shutil = runner.shutil, SimpleNamespace(which=lambda name: None)
    try:
        for tool, approved in (("dalfox", True), ("feroxbuster", False)):
            try:
                runner.run_tool(conn, eng, tool, "http://web.acme.test", use_sample=False, approved=approved)
                raise AssertionError(f"{tool} ran live without a binary")
            except ValueError as exc:
                assert "not installed" in str(exc), exc
    finally:
        runner.shutil = real
    assert len(db.get_workspace(conn, eid)["findings"]) == findings

    # out-of-scope still wins over approval
    try:
        runner.run_tool(conn, eng, "sqlmap", "http://evil.test", use_sample=False, approved=True)
        raise AssertionError("out-of-scope write was allowed")
    except runner.OutOfScope:
        pass

    print("test_webapp: all passed")


if __name__ == "__main__":
    check()
