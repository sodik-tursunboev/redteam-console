"""Wave F part 2: ldapdomaindump, PingCastle, hashcat. Run: python tests/test_adextra.py."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import attack_map  # noqa: E402
import db  # noqa: E402
import parsers  # noqa: E402
import webimport  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    ld = parsers.parse_ldapdomaindump(_s("ldapdomaindump_sample.json"))
    assert len(ld) == 4, ld      # summary + adminCount + PASSWD_NOTREQD + never-expires
    assert ld[0]["name"].startswith("LDAP enum: 4 users")
    assert next(f for f in ld if "svc-legacy" in f["name"])["severity"] == "high"   # PASSWD_NOTREQD

    pc = parsers.parse_pingcastle(_s("pingcastle_sample.xml"))
    assert len(pc) == 3 and [f["severity"] for f in pc] == ["high", "medium", "low"], pc

    hc = parsers.parse_hashcat_potfile(_s("hashcat_sample.txt"))
    assert len(hc) == 1 and "3 password" in hc[0]["name"], hc
    assert "Summer2024" not in json.dumps(hc) and "P@ssw0rd123" not in json.dumps(hc)  # no plaintext

    # ingest + end-to-end no-plaintext check
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["*.acme.test"])
    assert webimport.ingest_ldapdomaindump(conn, eid, _s("ldapdomaindump_sample.json"))["findings_added"] == 4
    assert webimport.ingest_pingcastle(conn, eid, _s("pingcastle_sample.xml"))["findings_added"] == 3
    assert webimport.ingest_hashcat(conn, eid, _s("hashcat_sample.txt"))["findings_added"] == 1

    blob = json.dumps(db.get_workspace(conn, eid)) + json.dumps(db.get_timeline(conn, eid))
    for secret in ("Summer2024!", "P@ssw0rd123", "31d6cfe0d16ae931"):
        assert secret not in blob, f"secret leaked: {secret}"

    ids = {t["id"] for t in attack_map.observed(db.get_workspace(conn, eid), [], None)}
    assert "T1110.002" in ids and "T1087.002" in ids, ids   # cracking + domain account discovery

    print("test_adextra: all passed")


if __name__ == "__main__":
    check()
