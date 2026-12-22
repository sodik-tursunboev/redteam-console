"""Engagement intelligence: cross-workspace correlation, reachability, host risk.
Run: python tests/test_intel.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import attackpaths  # noqa: E402
import intel  # noqa: E402


def _cats(res):
    return {m["category"] for m in res["moves"]}


def _by_title(res, needle):
    return [m for m in res["moves"] if needle.lower() in m["title"].lower()]


def check():
    # reachability is a plain transitive closure
    edges = [("SVC-WEB@ACME.TEST", "DC01.ACME.TEST", "AllowedToAct"),
             ("DC01.ACME.TEST", "DOMAIN ADMINS@ACME.TEST", "GenericAll")]
    assert intel.reachable(edges, ["SVC-WEB@ACME.TEST"]) == {"DC01.ACME.TEST", "DOMAIN ADMINS@ACME.TEST"}
    assert intel.reachable(edges, ["DOMAIN ADMINS@ACME.TEST"]) == set()

    ws = {
        "hosts": [
            {"address": "10.10.10.5", "hostnames": ["web01"],
             "services": [{"port": 445, "proto": "tcp", "service": "microsoft-ds"},
                          {"port": 80, "proto": "tcp", "service": "http"},
                          {"port": 22, "proto": "tcp", "service": "ssh"}]},
            {"address": "10.10.10.6", "hostnames": [], "services": [{"port": 445, "proto": "tcp", "service": "microsoft-ds"}]},
            {"address": "10.10.10.7", "hostnames": [], "services": [{"port": 445, "proto": "tcp", "service": "microsoft-ds"}]},
        ],
        "findings": [
            {"tool": "nuclei", "name": "exposed .git", "severity": "medium", "host": "http://10.10.10.5"},
            {"tool": "netexec", "name": "valid credential: ACME\\svc-web", "severity": "high", "host": "10.10.10.5"},
            {"tool": "sharphound", "name": "Kerberoastable: SVC-SQL@ACME.TEST", "severity": "medium", "host": None},
        ],
        "credentials": [{"username": "svc-web", "domain": "ACME", "host": "10.10.10.5",
                         "protocol": "smb", "admin": 1, "tool": "netexec"}],
        "vulnerabilities": [{"cve": "CVE-2021-41773", "cvss": 9.8, "title": "Apache path traversal → RCE",
                             "host": "10.10.10.5", "service": "80/tcp Apache 2.4.49"}],
        "endpoints": [{"method": "DELETE", "path": "/users/{id}", "auth": False, "params": [], "source": "openapi"}],
        "persistence": {"items": [{"mechanism": "scheduled task", "overdue": 1}], "outstanding": 1, "overdue": 1},
    }
    nodes = [{"name": "SVC-WEB@ACME.TEST", "ntype": "User", "owned": 1, "high_value": 0},
             {"name": "DC01.ACME.TEST", "ntype": "Computer", "owned": 0, "high_value": 0},
             {"name": "DOMAIN ADMINS@ACME.TEST", "ntype": "Group", "owned": 0, "high_value": 1}]
    paths = attackpaths.find_paths(edges, ["SVC-WEB@ACME.TEST"], ["DOMAIN ADMINS@ACME.TEST"])
    assert paths and paths[0]["length"] == 2

    res = intel.analyze(ws, edges, paths, nodes, ["10.10.10.0/24"])

    # every reasoning branch fired, and nothing is just echoed from one tool
    assert {"exposure", "lateral", "privesc", "coverage", "creds", "cleanup"} <= _cats(res), _cats(res)

    # A: critical CVE on a host we hold a credential for -> footheld boost in the rationale
    expo = _by_title(res, "CVE-2021-41773")[0]
    assert expo["severity"] == "critical" and "already hold a credential" in expo["rationale"]
    assert "T1190" == expo["attack"]["id"]

    # B: admin SMB cred -> 2 other SMB hosts are the lateral surface (not the host we already own)
    spray = _by_title(res, "Spray validated SMB")[0]
    assert "10.10.10.6" in " ".join(spray["evidence"]) and "10.10.10.7" in " ".join(spray["evidence"])
    assert "10.10.10.5" not in " ".join(e for e in spray["evidence"] if e and e[0].isdigit())  # own host excluded

    # C: owned -> path -> high value is the headline, critical, names the chain
    pv = _by_title(res, "Privilege-escalation path")[0]
    assert pv["severity"] == "critical" and "DOMAIN ADMINS" in pv["title"] and "AllowedToAct" in " ".join(pv["evidence"])

    # E: SMB on .6/.7 flagged as un-enumerated; .5 is NOT (netexec finding covers it)
    smb_gaps = _by_title(res, "SMB on")
    gap_hosts = {h for m in smb_gaps for h in ("10.10.10.6", "10.10.10.7") if h in m["title"]}
    assert gap_hosts == {"10.10.10.6", "10.10.10.7"}, gap_hosts
    assert not _by_title(res, "SMB on 10.10.10.5")
    assert not _by_title(res, "Web surface on 10.10.10.5")        # nuclei already ran there

    # F/G/H present
    assert _by_title(res, "roastable") and _by_title(res, "Unauthenticated DELETE") and _by_title(res, "OVERDUE")

    # moves are priority-ordered; the top one is critical; posture reflects that
    prios = [m["priority"] for m in res["moves"]]
    assert prios == sorted(prios, reverse=True) and res["moves"][0]["severity"] == "critical"
    assert res["summary"]["posture"] == "Critical" and res["summary"]["moves"] == len(res["moves"])

    # reachability: the owned principal's blast radius reaches a high-value target
    r = next(x for x in res["reachability"] if x["principal"] == "SVC-WEB@ACME.TEST")
    assert r["reaches"] == 2 and r["hits_high_value"] == ["DOMAIN ADMINS@ACME.TEST"]

    # host risk: the foot-held, CVSS-9.8 host ranks top and explains itself
    assert res["hosts"][0]["host"] == "10.10.10.5"
    top = res["hosts"][0]
    assert top["foothold"] is True and top["max_cvss"] == 9.8 and top["score"] > 0
    assert [h["score"] for h in res["hosts"]] == sorted([h["score"] for h in res["hosts"]], reverse=True)

    # admin credential but NO graph -> the engine tells you to go map it
    res2 = intel.analyze(
        {"hosts": [], "findings": [], "endpoints": [],
         "credentials": [{"username": "administrator", "host": "10.0.0.5", "protocol": "smb", "admin": 1, "tool": "secretsdump"}],
         "vulnerabilities": []},
        [], [], [], ["10.0.0.0/24"])
    assert _by_title(res2, "AD graph is empty"), [m["title"] for m in res2["moves"]]

    # empty engagement: no moves, baseline posture, no crash
    empty = intel.analyze({"hosts": [], "findings": [], "credentials": [], "vulnerabilities": [], "endpoints": []},
                          [], [], [], [])
    assert empty["moves"] == [] and empty["summary"]["posture"] == "Baseline" and empty["hosts"] == []

    print("test_intel: all passed")


if __name__ == "__main__":
    check()
