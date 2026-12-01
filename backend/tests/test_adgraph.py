"""AD ingest + attack paths through the DB. Run: python tests/test_adgraph.py.

Proves the cross-phase link: a credential validated in the Foothold phase marks
its graph node 'owned', and the path-finder then routes it to Domain Admins.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import adgraph  # noqa: E402
import db  # noqa: E402

SAMPLE = os.path.join(BACKEND, "samples", "sharphound_sample.json")


def check():
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "ad", ["10.10.10.0/24"])

    # no creds yet -> ingest marks nothing owned -> no paths
    text = open(SAMPLE, encoding="utf-8").read()
    counts = adgraph.ingest(conn, eid, text)
    assert counts["nodes"] == 10 and counts["edges"] == 10, counts
    assert counts["high_value"] == 3, counts        # DOMAIN ADMINS + DC01 + ACME.TEST
    assert counts["owned"] == 0, counts
    assert adgraph.attack_paths(conn, eid) == []

    # Kerberoast / DCSync / RBCD surfaced as findings
    fnames = [f["name"] for f in db.get_workspace(conn, eid)["findings"]]
    assert any("Kerberoastable: SVC-WEB" in n for n in fnames), fnames
    assert any(n.startswith("DCSync:") for n in fnames), fnames
    assert any(n.startswith("RBCD:") for n in fnames), fnames

    # Foothold validates alice; re-link -> alice owned. Re-ingest is idempotent (no dup findings).
    db.add_credential(conn, eid, {"user": "alice", "domain": "acme.test",
                                  "host": "10.10.10.12", "admin": True, "protocol": "smb"}, "netexec")
    conn.commit()
    counts = adgraph.ingest(conn, eid, text)
    assert counts["owned"] == 1, counts
    fnames2 = [f["name"] for f in db.get_workspace(conn, eid)["findings"]]
    assert fnames2.count("DCSync: IT ADMINS@ACME.TEST") == 1, "findings duplicated on re-ingest"

    # alice reaches Domain Admins (ACL, 3h) and the domain (DCSync, via IT Admins)
    paths = adgraph.attack_paths(conn, eid)
    da = next(p for p in paths if p["path"][-1] == "DOMAIN ADMINS@ACME.TEST")
    assert da["path"][0] == "ALICE@ACME.TEST" and "GenericAll" in da["path"] and da["length"] == 3, da
    assert any(p["path"][-1] == "ACME.TEST" and "DCSync" in p["path"] for p in paths), paths

    # ADCS: certipy ESC1 adds HELP DESK -> Domain Admins, shortening alice's DA path to 2 hops
    certipy = open(os.path.join(BACKEND, "samples", "certipy_sample.json"), encoding="utf-8").read()
    res = adgraph.ingest_certipy(conn, eid, certipy)
    assert res["edges_added"] == 1 and res["findings_added"] == 1, res
    da2 = next(p for p in adgraph.attack_paths(conn, eid) if p["path"][-1] == "DOMAIN ADMINS@ACME.TEST")
    assert da2["length"] == 2 and "ADCS-ESC1" in da2["path"], da2

    print("test_adgraph: all passed")


if __name__ == "__main__":
    check()
