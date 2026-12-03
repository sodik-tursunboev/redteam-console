"""Phase 9: post-exploitation orchestration (document-only ingests).
Run: python tests/test_postex.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import postex  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    # linpeas: only '[+]' lines become findings; severity from confidence wording.
    lp = parsers.parse_linpeas(_s("linpeas_sample.txt"))
    assert len(lp) == 4, lp
    pwnkit = next(f for f in lp if "PwnKit" in f["name"])
    assert pwnkit["severity"] == "high" and pwnkit["template"] == "CVE-2021-4034", pwnkit
    assert sum(1 for f in lp if f["severity"] == "medium") == 2  # two POSSIBLE leads
    assert any(f["severity"] == "info" for f in lp)              # SUID enumeration line

    # Sliver C2 export -> one session finding per implant, tagged template="session".
    sv = parsers.parse_sliver_sessions(_s("sliver_sample.json"))
    assert len(sv) == 2 and all(f["template"] == "session" for f in sv), sv
    assert any("svc-web" in f["name"] and f["host"] == "WEB01" for f in sv)

    # Metasploit loot -> references only (name/host/path), no secret content.
    ml = parsers.parse_msf_loot(_s("msfloot_sample.json"))
    assert len(ml) == 3 and ml[0]["host"] == "10.10.10.5"

    # ingest glue writes to the workspace and returns counts the UI reports.
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.10.10.0/24"])
    assert postex.ingest_linpeas(conn, eid, _s("linpeas_sample.txt"))["findings_added"] == 4
    assert postex.ingest_sliver(conn, eid, _s("sliver_sample.json"))["findings_added"] == 2
    assert postex.ingest_msfloot(conn, eid, _s("msfloot_sample.json"))["loot_added"] == 3

    ws = db.get_workspace(conn, eid)
    assert len(ws["findings"]) == 6                       # 4 linpeas + 2 sliver
    assert len(ws["loot"]) == 3
    # document-only: no credentials/hosts are fabricated by post-ex ingests.
    assert ws["credentials"] == [] and ws["hosts"] == []

    print("test_postex: all passed")


if __name__ == "__main__":
    check()
