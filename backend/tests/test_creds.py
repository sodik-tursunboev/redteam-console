"""Wave F credential/AD-depth tools. Run: python tests/test_creds.py.

The headline check: hashes and passwords from the samples must NEVER reach the
stored workspace — these tools record identities only.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import attack_map  # noqa: E402
import credimport  # noqa: E402
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    kb = parsers.parse_kerbrute(_s("kerbrute_sample.txt"))
    assert len(kb) == 2 and {c["user"] for c in kb} == {"svc-web", "jdoe"}, kb
    assert "Summer2024!" not in json.dumps(kb)                 # password dropped

    spn = parsers.parse_getuserspns(_s("getuserspns_sample.txt"))
    assert len(spn) == 2 and all(f["severity"] == "high" for f in spn)
    assert any("svc-sql" in f["name"] for f in spn)

    npu = parsers.parse_getnpusers(_s("getnpusers_sample.txt"))
    assert len(npu) == 1 and "mlopez" in npu[0]["name"]

    sd = parsers.parse_secretsdump(_s("secretsdump_sample.txt"))
    assert len(sd) == 4, sd
    admin = next(c for c in sd if c["user"] == "Administrator")
    assert admin["admin"] is True
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" not in json.dumps(sd)   # NT hash dropped

    rp = parsers.parse_responder(_s("responder_sample.txt"))
    assert len(rp) == 2 and {c["user"] for c in rp} == {"bob", "alice"}

    # --- end-to-end: ingest everything, then prove no secret is stored ---
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["*.acme.test"])
    eng = db.get_engagement(conn, eid)

    assert credimport.ingest_secretsdump(conn, eid, _s("secretsdump_sample.txt"))["credentials_added"] == 4
    assert credimport.ingest_responder(conn, eid, _s("responder_sample.txt"))["credentials_added"] == 2
    runner.run_tool(conn, eng, "getuserspns", "dc01.acme.test", use_sample=True)
    runner.run_tool(conn, eng, "kerbrute", "dc01.acme.test", use_sample=True)   # sample mode: no approval

    blob = json.dumps(db.get_workspace(conn, eid)) + json.dumps(db.get_timeline(conn, eid))
    for secret in ("31d6cfe0d16ae931b73c59d7e0c089c0", "f3c9b2e1d4a5968770b1c2d3e4f5a6b7",
                   "a9b8c7d6e5f40312", "krb5tgs", "krb5asrep", "Summer2024", "Spring2026"):
        assert secret not in blob, f"secret leaked into storage: {secret}"

    # live logins need approval (lockout risk): the spray, and the test of given credentials
    for tool in ("kerbrute", "netexec"):
        try:
            runner.run_tool(conn, eng, tool, "dc01.acme.test", use_sample=False, creds="ann:hunter2")
            raise AssertionError(f"{tool} ran live without approval")
        except runner.NeedsApproval as exc:
            assert "lock accounts" in str(exc) and "hunter2" not in str(exc)
        last = db.get_timeline(conn, eid)[0]  # newest first
        assert last["message"] == f"{tool} live run blocked — approval required", last

    # ATT&CK picks up the credential sources
    ids = {t["id"] for t in attack_map.observed(db.get_workspace(conn, eid), [], None)}
    assert "T1003" in ids and "T1557.001" in ids, ids   # secretsdump + responder

    print("test_creds: all passed")


if __name__ == "__main__":
    check()
