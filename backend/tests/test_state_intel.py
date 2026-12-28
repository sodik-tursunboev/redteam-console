"""Intel engine: scope, host matching, attack-path edges, version ranges, ATT&CK ids.
Run: python tests/test_state_intel.py."""
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import attack_map  # noqa: E402
import attackpaths  # noqa: E402
import intel  # noqa: E402
import vulnmap  # noqa: E402


def _host(address, *ports, names=()):
    return {"address": address, "hostnames": list(names),
            "services": [{"port": p, "proto": "tcp", "service": None} for p in ports]}


def _run(scope, hosts=(), nodes=(), edges=(), **ws):
    paths = attackpaths.find_paths(edges, [n["name"] for n in nodes if n["owned"]],
                                   [n["name"] for n in nodes if n["high_value"]])
    base = {"hosts": list(hosts), "findings": [], "credentials": [], "vulnerabilities": [], "endpoints": []}
    return intel.analyze({**base, **ws}, list(edges), paths, list(nodes), scope)


def _do(res):
    return "\n".join(m["action"] for m in res["moves"])


def check_scope():
    """Nothing is suggested that the scope gate would refuse."""
    hosts = [_host("10.0.0.5", 22, 80, 445), _host("10.0.0.1", 22, 80, 445),            # .1 is excluded
             _host("8.8.8.8", 22, 80, 445),                                             # never in scope
             _host("10.0.0.6", 445, names=["vpn.acme.test"]),                           # excluded by name
             _host("172.16.0.9", 80, names=["app.acme.test"])]                          # in scope by name
    scope = ["10.0.0.0/24", "*.acme.test", "!10.0.0.1", "!vpn.acme.test"]
    cred = {"username": "bob", "host": "10.0.0.9", "protocol": "smb", "admin": 1, "tool": "netexec"}
    vulns = [{"cve": f"CVE-{h['address']}", "cvss": 9.8, "host": h["address"]} for h in hosts]
    vulns.append({"cve": "CVE-IMG", "cvss": 9.8, "host": "acme/web:1.4 (debian 12)", "service": "openssl 3.0"})
    res = _run(scope, hosts, credentials=[cred], vulnerabilities=vulns)
    for m in res["moves"]:
        if m["category"] != "exposure":
            for bad in ("10.0.0.1 ", "10.0.0.1.", "10.0.0.1,", "8.8.8.8", "10.0.0.6", "vpn.", "172.16.0.9"):
                assert bad not in m["action"] + " ", (bad, m)
        elif "CVE-10.0.0.5" in m["title"] or "CVE-172" in m["title"]:
            assert m["action"].startswith("Validate"), m
        else:
            assert "do not test it" in m["action"], m
    assert "netexec smb against: 10.0.0.5 " in _do(res) and "against app.acme.test" in _do(res)
    assert {h["host"]: h["in_scope"] for h in res["hosts"]} == {
        "10.0.0.5": True, "10.0.0.1": False, "8.8.8.8": False, "10.0.0.6": False, "172.16.0.9": True}
    # no scope, or an exclusion nobody can read: the gate refuses everything, so nothing is suggested
    for closed in ([], ["10.0.0.0/24", "!10.0.0.*"]):
        assert not [m for m in _run(closed, hosts, credentials=[{**cred, "admin": 0}])["moves"]]

    # an attack path through an excluded machine is reported, not recommended
    nodes = [{"name": "BOB@ACME.TEST", "owned": 1, "high_value": 0}, {"name": "DC01.ACME.TEST", "owned": 0, "high_value": 1}]
    edges = [("BOB@ACME.TEST", "DC01.ACME.TEST", "AllowedToAct")]
    walk = lambda sc, *h: _do(_run(sc, h, nodes, edges))
    assert walk(["10.0.0.0/24"]).startswith("Walk the chain")
    assert walk(["10.0.0.0/24", "!dc01.acme.test"]).startswith("Do not walk it: DC01.ACME.TEST")
    assert "Do not walk it" in walk(["10.0.0.0/24", "!10.0.0.2"], _host("10.0.0.2", names=["dc01.acme.test"]))


def check_host_match():
    """10.0.0.1 is not 10.0.0.10, and web01 of one domain is not web01 of another."""
    same = intel._toks(_host("10.0.0.1", names=["web01.acme.test", "db"]))
    for field, want in (("10.0.0.1", True), ("10.0.0.10", False), ("110.0.0.1", False), ("http://10.0.0.1:8080/x", True),
                        ("http://10.0.0.10/?u=10.0.0.1", False), ("web01.acme.test/10.0.0.99", True), ("10.0.0.1:443", True),
                        ("WEB01", True), ("web01.acme.test", True), ("web01.other.test", False), ("web0", False),
                        ("db.acme.test", True), ("mydb", False), ("10.0.0.9", False), (None, False), ("", False)):
        assert bool(intel._refs(field) & same) is want, field
    v6 = intel._toks(_host("2001:db8::1"))
    assert intel._refs("http://[2001:db8::1]:80/") & v6 and not intel._refs("2001:db8::10") & v6

    # a finding on .10 must not hide that .1 was never looked at, nor a login on .10 count for .1
    res = _run(["10.0.0.0/24"], [_host("10.0.0.1", 22), _host("10.0.0.10", 22)],
               findings=[{"tool": "sshaudit", "name": "x", "severity": "high", "host": "10.0.0.10"}],
               credentials=[{"username": "bob", "host": "10.0.0.10", "protocol": "ssh", "admin": 0}],
               vulnerabilities=[{"cve": "CVE-1", "cvss": 9.8, "host": "10.0.0.1"}])
    assert "Run ssh-audit against 10.0.0.1." in _do(res) and "ssh-audit against 10.0.0.10" not in _do(res)
    assert "already hold" not in next(m["rationale"] for m in res["moves"] if "CVE-1" in m["title"])
    risk = {h["host"]: h for h in res["hosts"]}
    assert not risk["10.0.0.1"]["foothold"] and risk["10.0.0.1"]["findings"] == 0 and risk["10.0.0.10"]["foothold"]


def check_paths():
    """One replication right alone is not DCSync, so it is no step of a path."""
    for right, want in (("GetChanges", 0), ("GetChangesAll", 0), ("GetChangesInFilteredSet", 0), ("DCSync", 1)):
        edges = [("SYNC@A.TEST", "A.TEST", right)]
        assert len(attackpaths.find_paths(edges, ["SYNC@A.TEST"], ["A.TEST"])) == want, right
        assert len(intel.reachable(edges, ["SYNC@A.TEST"])) == want, right
        assert intel._reach_all(edges, ["SYNC@A.TEST"])[0]["SYNC@A.TEST"].bit_count() == want, right

    # the shared searches give what one plain search per account gives, cycles included
    rnd = random.Random(7)
    for _ in range(300):
        names = [str(i) for i in range(rnd.randint(2, 12))]
        edges = [(rnd.choice(names), rnd.choice(names), rnd.choice("ab")) for _ in range(rnd.randint(1, 25))]
        targets = rnd.sample(names, rnd.randint(1, 2))
        mask, bit = intel._reach_all(edges, names)
        got = {(p["path"][0], p["path"][-1]): p for p in attackpaths.find_paths(edges, names, targets)}
        want = {}
        for s in names:
            assert {n for n in names if mask[s] >> bit[n] & 1} == intel.reachable(edges, [s]), (s, edges)
            ring, seen = {s}, {s}
            for depth in range(1, 7):
                ring = {d for a, d, _ in edges if a in ring} - seen
                seen |= ring
                want.update({(s, t): depth for t in ring if t in targets and s not in targets})
        assert {k: p["length"] for k, p in got.items()} == want, edges
        for p in got.values():
            hops = list(zip(p["path"][0::2], p["path"][2::2], p["path"][1::2]))
            assert len(hops) == p["length"] and set(hops) <= set(edges), p


def check_versions():
    """Versions are compared as numbers and over the affected range, in the form nmap prints them."""
    for product, version, want in (
            ("OpenSSH", "8.9p1", 1), ("OpenSSH", "8.9p1 Ubuntu 3ubuntu0.1", 1), ("OpenSSH", "9.7p1", 1),
            ("OpenSSH", "8.5p1", 1), ("OpenSSH", "8.4p1 Debian 5", 0), ("OpenSSH", "9.8p1", 0), ("OpenSSH", "10.0p2", 0),
            ("OpenSSH", "for_Windows_8.6", 0), ("nginx", "1.18.0", 1), ("nginx", "1.9.15", 1), ("nginx", "1.20.0", 1),
            ("nginx", "1.20.1", 0), ("nginx", "1.27.3", 0), ("nginx", "0.6.17", 0), ("Exim smtpd", "4.91", 1),
            ("Exim smtpd", "4.92.3", 0), ("Exim smtpd", "4.9", 0), ("Apache httpd", "2.4.49", 1),
            ("Apache httpd", "2.4.49 ((Unix))", 1), ("Apache httpd", "2.4.490", 0), ("Apache httpd", "2.4.4", 0),
            ("vsftpd", "2.3.4", 1), ("vsftpd", "2.3.5", 0), ("ProFTPD", "1.3.5", 1), ("ProFTPD", "1.3.5a", 0),
            ("nginx", None, 0), ("nginx", "", 0), (None, "8.9p1", 0), ("OpenSSH", "9" * 5000, 0)):
        got = vulnmap.correlate([{"host": "h", "port": 1, "proto": "tcp", "product": product, "version": version}])
        assert len(got) == want, (product, version, got)
        assert not got or ("may be patched" in got[0]["title"]) is (" " in version), got


def check_attack_ids():
    """The technique names in a client report have to mean what happened."""
    ids = lambda **ws: {t["id"]: (t["tactic"], t["name"]) for t in attack_map.observed(ws.pop("ws", {}), [], ws)}
    got = ids(ws={"findings": [{"name": "valid credential: a\\b"}, {"name": "SNMP community 'public' accepted"}],
                  "loot": [{"kind": "screenshot"}]})                   # gowitness: a web page, not a victim's desktop
    assert got == {"T1078": ("Initial Access", "Valid Accounts"),
                   "T1602.001": ("Collection", "Data from Configuration Repository: SNMP (MIB Dump)")}, got
    for label, want in (("Scheduled task", "T1053"), ("cron job", "T1053"), ("web shell", "T1505.003"), ("SSH key", "T1098.004"),
                        ("local user account", "T1136"), ("Windows service", "T1543"), ("registry run key", "T1547.001"),
                        ("something else", None), (None, None)):
        assert list(ids(items=[{"mechanism": label}])) == ([want] if want else []), label
    for path, want in ((["MemberOf", "DCSync"], "T1003.006"), (["ADCS-ESC4"], "T1649"), (["AllowedToAct"], "T1098"),
                       (["MemberOf", "GenericAll"], "T1098"), (["ForceChangePassword"], "T1098"),
                       (["AdminTo", "HasSession"], "T1550"), (["MemberOf", "AdminTo"], "T1021"), (["MemberOf"], "T1078")):
        assert intel._edge_attack(path)["id"] == want, path


def check_claims():
    """A move says no more than the data shows."""
    eps = [{"method": "POST", "path": "/a", "auth": 0, "source": s} for s in ("openapi", "arjun")]   # arjun never knows
    assert len([m for m in _run([], endpoints=eps)["moves"] if m["title"].startswith("Unauthenticated")]) == 1
    res = _run(["10.0.0.0/24"], [_host("10.0.0.5", 22, 80, 445)],
               credentials=[{"username": "administrator", "domain": "WEB01", "host": "10.0.0.5", "protocol": "smb", "admin": 1}])
    text = " ".join(m["rationale"] for m in res["moves"])
    assert "proves domain access" not in text and "has run against it" not in text, text


def check_speed():
    """A big engagement must not freeze the console: this runs on every refresh."""
    hosts = [_host(f"10.0.{i // 250}.{i % 250}", 22, 80, 445, names=[f"h{i}.acme.test"]) for i in range(1000)]
    findings = [{"tool": "nuclei", "name": "x", "severity": "low", "host": f"http://h{i % 1000}.acme.test/{i}"}
                for i in range(10000)]
    vulns = [{"cve": f"CVE-{i}", "cvss": 8, "host": hosts[i % 1000]["address"]} for i in range(3000)]
    t = time.perf_counter()
    res = _run(["10.0.0.0/16"], hosts, findings=findings, vulnerabilities=vulns)
    took = time.perf_counter() - t
    assert took < 5 and res["hosts"][0]["findings"] == 10, took

    # a dumped domain: every user owned, everybody admin on a few machines
    users = [f"U{i}@A.TEST" for i in range(5000)]
    edges = [(u, "DOMAIN USERS@A.TEST", "MemberOf") for u in users]
    edges += [(u, f"G{i % 700}@A.TEST", "MemberOf") for i, u in enumerate(users)]
    edges += [(f"G{i}@A.TEST", f"C{i}.A.TEST", "AdminTo") for i in range(700)]
    edges += [("DOMAIN USERS@A.TEST", f"C{i}.A.TEST", "AdminTo") for i in range(0, 700, 9)]
    edges += [(f"C{i % 700}.A.TEST", u, "HasSession") for i, u in enumerate(users)] + [("C9.A.TEST", "DA@A.TEST", "HasSession")]
    nodes = [{"name": u, "owned": 1, "high_value": 0} for u in users] + [{"name": "DA@A.TEST", "owned": 0, "high_value": 1}]
    t = time.perf_counter()
    res = _run([], nodes=nodes, edges=edges)
    took = time.perf_counter() - t
    assert took < 10 and res["reachability"][0]["hits_high_value"] == ["DA@A.TEST"], took


if __name__ == "__main__":
    check_scope()
    check_host_match()
    check_paths()
    check_versions()
    check_attack_ids()
    check_claims()
    check_speed()
    print("test_state_intel: all passed")
