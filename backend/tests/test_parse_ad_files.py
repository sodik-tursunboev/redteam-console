"""AD exports as the collectors really write them: one SharpHound file per type, certipy's nested JSON,
ldapdomaindump's one file per type. Run: python tests/test_parse_ad_files.py (from backend/)."""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import adgraph  # noqa: E402
import db  # noqa: E402
import parsers  # noqa: E402

D = "S-1-5-21-1-2-3"


def _files():
    def f(kind, *objs):
        return json.dumps({"data": list(objs), "meta": {"methods": 0, "type": kind, "count": len(objs), "version": 6}})

    def o(sid, name, **kw):
        return {"ObjectIdentifier": sid, "Properties": {"name": name}, "Aces": [], **kw}

    return {
        "users": f("users", o(f"{D}-1104", "ALICE@ACME.TEST"), o(f"{D}-110", "BOB@ACME.TEST")),
        "groups": f("groups",
                    o(f"{D}-1201", "HELP DESK@ACME.TEST", Members=[{"ObjectIdentifier": f"{D}-1104", "ObjectType": "User"}]),
                    # a German domain: only the number says what this group is
                    o(f"{D}-512", "DOMÄNEN-ADMINS@ACME.TEST", Aces=[
                        {"PrincipalSID": f"{D}-1201", "PrincipalType": "Group", "RightName": "GenericAll"}]),
                    o(f"{D}-1300", "FORMER DOMAIN ADMINS@ACME.TEST"), o(f"{D}-1301", "DHCP ADMINISTRATORS@ACME.TEST")),
        "computers": f("computers", o(f"{D}-1500", "WEB01.ACME.TEST", LocalGroups=[
            {"ObjectIdentifier": f"{D}-1500-544", "Name": "ADMINISTRATORS@WEB01.ACME.TEST", "Collected": True,
             "Results": [{"ObjectIdentifier": f"{D}-1201", "ObjectType": "Group"}]},
            {"ObjectIdentifier": f"{D}-1500-555", "Name": "REMOTE DESKTOP USERS@WEB01.ACME.TEST", "Collected": True,
             "Results": [{"ObjectIdentifier": f"{D}-110", "ObjectType": "User"}]}],
            Sessions={"Collected": True, "Results": [{"UserSID": f"{D}-110", "ComputerSID": f"{D}-1500"}]})),
        "domains": f("domains", o(D, "ACME.TEST", Aces=[
            {"PrincipalSID": f"{D}-1201", "RightName": r} for r in ("GetChanges", "GetChangesAll")])),
    }


def check_sharphound_in_any_order():
    """Each file alone gave no edge to an object of another file: no path, and "No attack paths" in the report."""
    files = _files()
    want = {("ALICE@ACME.TEST", "HELP DESK@ACME.TEST", "MemberOf"),
            ("HELP DESK@ACME.TEST", "DOMÄNEN-ADMINS@ACME.TEST", "GenericAll"),
            ("HELP DESK@ACME.TEST", "WEB01.ACME.TEST", "AdminTo"),
            ("WEB01.ACME.TEST", "BOB@ACME.TEST", "HasSession"),
            ("HELP DESK@ACME.TEST", "ACME.TEST", "DCSync")}
    for order in itertools.permutations(files):
        conn = db.connect(":memory:")
        eid = db.create_engagement(conn, "e", ["*.acme.test"])
        db.add_credential(conn, eid, {"user": "alice", "domain": "acme.test", "host": "10.0.0.5",
                                      "protocol": "smb", "admin": False}, "netexec")
        for kind in order:
            counts = adgraph.ingest(conn, eid, files[kind])
        assert set(db.get_graph_edges(conn, eid)) == want, (order, db.get_graph_edges(conn, eid))
        assert counts["unnamed"] == 0 and counts["high_value"] == 2, counts
        names = [f["name"] for f in db.get_workspace(conn, eid)["findings"]]
        assert names == ["DCSync: HELP DESK@ACME.TEST"], (order, names)
        ends = {p["path"][-1] for p in adgraph.attack_paths(conn, eid)}
        assert ends == {"DOMÄNEN-ADMINS@ACME.TEST", "ACME.TEST"}, ends


def check_missing_files_are_said():
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["*.acme.test"])
    counts = adgraph.ingest(conn, eid, _files()["groups"])
    assert counts["unnamed"] == 1, counts
    assert "1 linked object(s) not imported yet" in db.get_timeline(conn, eid)[0]["message"]


def check_certipy_as_written():
    """Vulnerable templates and authorities of a real file gave nothing, or an edge to a made-up domain."""
    real = {
        "Certificate Authorities": {"0": {"CA Name": "ACME-CA", "DNS Name": "dc01.acme.test",
                                          "[!] Vulnerabilities": {"ESC8": "Web Enrollment is enabled"}}},
        "Certificate Templates": {
            "0": {"Template Name": "Web", "Permissions": {"Enrollment Permissions": {"Enrollment Rights": [
                "ACME.TEST\\Domain Users", "ACME.TEST\\Domain Admins", "Authenticated Users"]}},
                  "[!] Vulnerabilities": {"ESC1": "can enroll"}},
            "1": {"Template Name": "Loose", "Permissions": {
                "Enrollment Permissions": {"Enrollment Rights": ["ACME.TEST\\Domain Users"]},
                "Object Control Permissions": {"Owner": "ACME.TEST\\Enterprise Admins",
                                               "Write Dacl Principals": ["ACME.TEST\\Help Desk"]}},
                  "[!] Vulnerabilities": {"ESC4": "dangerous permissions"}},
            "2": {"Template Name": "User"}}}
    out = parsers.parse_certipy(json.dumps(real))
    assert [f["template"] for f in out["findings"]] == ["ESC8", "ESC1", "ESC4"], out
    da = "DOMAIN ADMINS@ACME.TEST"
    assert [(e["src"], e["dst"], e["etype"]) for e in out["edges"]] == [
        ("DOMAIN USERS@ACME.TEST", da, "ADCS-ESC1"), ("AUTHENTICATED USERS", da, "ADCS-ESC1"),
        ("HELP DESK@ACME.TEST", da, "ADCS-ESC4")], out["edges"]
    none = parsers.parse_certipy('{"Certificate Templates": "[!] Could not find any certificate templates"}')
    assert none == {"edges": [], "findings": []}


def check_ldapdomaindump_as_written():
    users = [{"dn": "CN=svc,OU=X,DC=acme,DC=test", "attributes": {
        "sAMAccountName": ["svc"], "userAccountControl": [544], "adminCount": [1],
        "objectClass": ["top", "person", "organizationalPerson", "user"]}},
        {"dn": "CN=PC1,DC=acme,DC=test", "attributes": {
            "sAMAccountName": ["PC1$"], "userAccountControl": [4128], "objectClass": ["top", "user", "computer"]}}]
    out = parsers.parse_ldapdomaindump(json.dumps(users))
    assert [(f["name"], f["host"]) for f in out] == [
        ("LDAP enum: 1 users, 0 groups, 1 computers", "acme.test"),
        ("Privileged account (adminCount): svc", "acme.test"), ("PASSWD_NOTREQD: svc", "acme.test")], out


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_ad_files: all passed")


if __name__ == "__main__":
    check()
