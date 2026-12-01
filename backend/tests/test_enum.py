"""Wave C enumeration parsers + runner wiring. Run: python tests/test_enum.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    nk = parsers.parse_nikto(_s("nikto_sample.json"))
    assert len(nk) == 4, nk
    assert next(f for f in nk if "/admin" in (f["matched_at"] or ""))["severity"] == "medium"
    assert next(f for f in nk if "X-Frame" in f["name"])["severity"] == "info"

    e4 = parsers.parse_enum4linux(_s("enum4linux_sample.json"))
    # null session (high) + public share WRITE (high) + netlogon READ (medium) + users info; NO ACCESS skipped
    assert len(e4) == 4, e4
    assert any(f["name"].startswith("SMB null session") and f["severity"] == "high" for f in e4)
    pub = next(f for f in e4 if "public" in f["name"])
    assert pub["severity"] == "high"
    assert not any("ADMIN$" in f["name"] for f in e4)

    ts = parsers.parse_testssl(_s("testssl_sample.json"))
    assert len(ts) == 4, ts                       # the OK row is dropped
    assert sum(1 for f in ts if f["severity"] == "high") == 2

    sm = parsers.parse_smbmap(_s("smbmap_sample.txt"))
    assert len(sm) == 3, sm                        # public (WRITE), netlogon, sysvol; NO ACCESS skipped
    assert next(f for f in sm if "public" in f["name"])["severity"] == "high"
    assert all(f["host"] == "10.10.10.20" for f in sm)

    sn = parsers.parse_snmp(_s("snmp_sample.txt"))
    assert len(sn) == 2 and sn[0]["severity"] == "high" and "public" in sn[0]["name"], sn

    # runner: enum tools are gated like other active tools
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.10.10.0/24"])
    eng = db.get_engagement(conn, eid)
    r = runner.run_tool(conn, eng, "enum4linux", "10.10.10.20", use_sample=True)
    assert r["count"] == 4
    try:
        runner.run_tool(conn, eng, "smbmap", "8.8.8.8", use_sample=True)
        raise AssertionError("enum tool not gated")
    except runner.OutOfScope:
        pass

    print("test_enum: all passed")


if __name__ == "__main__":
    check()
