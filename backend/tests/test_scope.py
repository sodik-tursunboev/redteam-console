"""Scope gate tests. Run: python tests/test_scope.py (from backend/). No pytest needed."""
import os
import sys
from subprocess import TimeoutExpired
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import runner  # noqa: E402
from scope import BadTarget, in_scope, parse_target, unreadable  # noqa: E402


def check():
    # fail closed
    assert in_scope("10.0.0.1", []) is False
    assert in_scope("", ["10.0.0.0/8"]) is False

    # CIDR
    assert in_scope("10.0.0.5", ["10.0.0.0/24"]) is True
    assert in_scope("10.0.1.5", ["10.0.0.0/24"]) is False
    assert in_scope("10.0.0.5", ["10.0.0.0/8"]) is True

    # exact IP
    assert in_scope("10.0.0.5", ["10.0.0.5"]) is True
    assert in_scope("10.0.0.6", ["10.0.0.5"]) is False
    # leading-zero octets are ambiguous (octal) -> rejected -> fails closed
    assert in_scope("10.0.0.05", ["10.0.0.5"]) is False

    # hostname exact, case-insensitive
    assert in_scope("App.Acme.Test", ["app.acme.test"]) is True
    assert in_scope("other.acme.test", ["app.acme.test"]) is False

    # wildcard: subdomains yes, apex no — unless apex is listed too
    assert in_scope("sub.acme.test", ["*.acme.test"]) is True
    assert in_scope("a.b.acme.test", ["*.acme.test"]) is True
    assert in_scope("acme.test", ["*.acme.test"]) is False
    assert in_scope("acme.test", ["*.acme.test", "acme.test"]) is True
    assert in_scope("evilacme.test", ["*.acme.test"]) is False  # no bare-suffix match

    # an IP target must not match a hostname entry and vice versa
    assert in_scope("10.0.0.5", ["app.acme.test"]) is False
    assert in_scope("app.acme.test", ["10.0.0.0/24"]) is False

    # garbage fails closed; junk scope entries are skipped, not fatal
    assert in_scope("not a host", ["10.0.0.0/24"]) is False
    assert in_scope("10.0.0.5", ["???", "10.0.0.0/24"]) is True

    # exclusions ("!entry") always win over inclusions
    s = ["10.0.0.0/24", "!10.0.0.1", "*.acme.test", "!*.prod.acme.test", "!vpn.acme.test"]
    assert in_scope("10.0.0.5", s) is True
    assert in_scope("10.0.0.1", s) is False             # excluded IP inside an included CIDR
    assert in_scope("app.acme.test", s) is True
    assert in_scope("db.prod.acme.test", s) is False    # excluded wildcard subtree
    assert in_scope("vpn.acme.test", s) is False        # excluded single host
    assert in_scope("10.0.0.5", ["10.0.0.0/24", "!10.0.0.0/28"]) is False  # excluded sub-CIDR
    assert in_scope("10.0.0.20", ["10.0.0.0/24", "!10.0.0.0/28"]) is True
    assert in_scope("10.0.0.5", ["!10.0.0.9"]) is False  # exclusions alone include nothing
    assert in_scope("10.0.0.5", ["10.0.0.0/24", "!"]) is True  # empty exclusion ignored
    assert in_scope("10.0.0.5", ["10.0.0.0/24", " ! 10.0.0.5 "]) is False  # whitespace tolerant

    # a range must lie wholly inside an inclusion and hold no excluded address
    assert in_scope("10.0.0.64/26", ["10.0.0.0/24", "!10.0.0.1"]) is True
    assert in_scope("10.0.0.0/24", ["10.0.0.0/24"]) is True
    assert in_scope("10.0.0.0/24", ["10.0.0.0/24", "!10.0.0.1"]) is False
    assert in_scope("10.0.0.5/24", ["10.0.0.0/24", "!10.0.0.200/30"]) is False
    assert in_scope("10.0.0.5/0", ["10.0.0.0/24"]) is False
    assert in_scope("10.0.0.0/23", ["10.0.0.0/24"]) is False
    assert in_scope("10.0.0.0/24", ["10.0.0.5"]) is False
    assert in_scope("2001:db8::/64", ["10.0.0.0/8", "2001:db8::/32"]) is True

    # dash ranges, in both spellings, as inclusion and exclusion
    for dash in ("!10.0.0.1-20", "!10.0.0.1-10.0.0.20", "! 10.0.0.1 - 20"):
        s = ["10.0.0.0/24", dash]
        assert [in_scope(f"10.0.0.{n}", s) for n in (0, 1, 13, 20, 21)] == [True, False, False, False, True], dash
        assert in_scope("10.0.0.16/28", s) is False and in_scope("10.0.0.32/28", s) is True
    assert in_scope("10.0.0.8/29", ["10.0.0.1-20"]) is True
    assert in_scope("10.0.0.16/29", ["10.0.0.1-20"]) is False

    # an IPv4 address written as IPv6 is the same machine
    assert in_scope("::ffff:10.0.0.1", ["::/0", "10.0.0.0/24", "!10.0.0.1"]) is False
    assert in_scope("10.0.0.1", ["10.0.0.0/24", "!::ffff:10.0.0.0/126"]) is False
    assert in_scope("10.0.0.4", ["10.0.0.0/24", "!::ffff:10.0.0.0/126"]) is True

    # an exclusion nobody can read blocks everything; an unreadable inclusion is only skipped
    assert unreadable(["10.0.0.0/24", "10.0.0.1-20", "!*.a.test", "dc01", " ", "!2001:db8::/32"]) == []
    for junk in ("10.0.0.*", "10.0.0", "10.0.0.05", "10.0.0.20-1", "10.0.0.1-300", "10.0.0.1 (exclude)",
                 "http://vpn.acme.test/", "vpn.acme.test:443", "a.test,b.test", "*.*.test", "10.0.0.0/33"):
        assert unreadable([junk, "!" + junk]) == [junk, "!" + junk], junk
        assert in_scope("10.0.0.5", ["10.0.0.0/24", junk]) is True, junk
        assert in_scope("10.0.0.5", ["10.0.0.0/24", "!" + junk]) is False, junk
        assert in_scope("app.acme.test", ["*.acme.test", "!" + junk]) is False, junk


def check_parse():
    ok = {
        "10.0.0.5": ("10.0.0.5", "", "10.0.0.5"),
        " App.Acme.Test:8443 ": ("app.acme.test", "8443", "app.acme.test:8443"),
        "10.0.0.5/24": ("10.0.0.0/24", "", "10.0.0.0/24"),
        "HTTP://Web.Acme.Test:8080/Item?Id=1&x=a@b#frag": (
            "web.acme.test", "8080", "http://web.acme.test:8080/Item?Id=1&x=a@b"),
        "https://web.acme.test?q=1": ("web.acme.test", "", "https://web.acme.test/?q=1"),
        "http://10.0.0.5#@8.8.8.8/": ("10.0.0.5", "", "http://10.0.0.5"),
        "2001:db8::1": ("2001:db8::1", "", "2001:db8::1"),
        "http://[2001:db8::1]:80/": ("2001:db8::1", "80", "http://[2001:db8::1]:80/"),
    }
    for raw, want in ok.items():
        assert tuple(parse_target(raw)) == want, (raw, parse_target(raw))
    for raw in BAD:
        try:
            parse_target(raw)
        except BadTarget as exc:
            assert "hunter2" not in str(exc)
        else:
            raise AssertionError(f"accepted {raw!r}")


# Each of these names an in-scope host first, or looks like one, and something else as well.
BAD = [
    "", "   ", "-iL", "10.0.0.5 8.8.8.8", "10.0.0.5\n8.8.8.8", "10.0.0.5,8.8.8.8", "10.0.0.5:80,8.8.8.8",
    "http://10.0.0.5/,http://8.8.8.8/", "10.0.0.5:80@8.8.8.8", "http://10.0.0.5@8.8.8.8/",
    "http://bob:hunter2@app.acme.test/", "http://8.8.8.8\\@10.0.0.5/", "app.acme.test/16", "app.acme.test/admin",
    "10.0.0.5/admin", "10.0.0.5/99", "file://10.0.0.5/etc/passwd", "http://", "http://%31.acme.test/",
    "http://\uff56pn.acme.test/", "10.0.0.5:99999", "10.0.0.5:", "10.0.0.1-20", "168430085", "http://2001:db8::1/", "[10.0.0.5]x",
]


def check_runner():
    """No tool may be started with anything but the checked target."""
    launched, events = [], []

    def fake_run(argv, **_):
        launched.append(argv)
        if "-o" in argv and argv[0] == "ffuf" or argv[0] in ("masscan", "gowitness"):
            with open(argv[-2] if argv[0] == "ffuf" else argv[-1], "w", encoding="utf-8") as f:
                f.write("[]")
        return SimpleNamespace(stdout="")

    dns = {"vpn2.acme.test": ["10.0.0.9", "10.0.0.1"], "gone.acme.test": [],
           "vpn6.acme.test": ["::ffff:10.0.0.1"]}
    asked = []

    def fake_dns(host):
        asked.append(host)
        return dns.get(host, ["10.0.0.7"])

    real = runner.shutil, runner.subprocess, runner.db, runner.TOOLS, runner._addresses
    runner._addresses = fake_dns
    runner.shutil = SimpleNamespace(which=lambda name: name)
    runner.subprocess = SimpleNamespace(run=fake_run, TimeoutExpired=TimeoutExpired)
    runner.db = SimpleNamespace(add_event=lambda conn, eid, kind, text: events.append((kind, text)))
    runner.TOOLS = {name: {**spec, "parse": lambda raw: []} for name, spec in runner.TOOLS.items()}
    eng = {"id": 1, "scope": ["10.0.0.0/24", "*.acme.test", "!10.0.0.1", "!vpn.acme.test"]}
    conn = SimpleNamespace(commit=lambda: None)

    def go(tool, target, eng=eng, **kw):
        launched.clear()
        asked.clear()
        try:
            runner.run_tool(conn, eng, tool, target, wordlist=__file__, creds="u:p", approved=True, **kw)
        except runner.OutOfScope:
            assert events[-1][0] == "BLOCKED" and "hunter2" not in events[-1][1]
            return None
        return launched[0] if launched else ["sample"]

    try:
        for tool, spec in runner.TOOLS.items():
            for raw in BAD:
                assert go(tool, raw) is None, (tool, raw, launched)
            if not spec.get("passive"):
                for raw in ("10.0.0.5/0", "10.0.0.5/24", "10.0.0.0/24", "8.8.8.8", "10.0.0.1", "http://vpn.acme.test/"):
                    assert go(tool, raw) is None, (tool, raw, launched)
            # a URL reaches URL tools whole and every other tool as the bare host
            argv = " ".join(go(tool, "http://Web.Acme.Test:8080/x"))
            assert "web.acme.test" in argv and "Web" not in argv, (tool, argv)
            assert ("http://web.acme.test:8080/x" in argv) is (tool in runner._URL_TOOLS), (tool, argv)
        assert "10.0.0.64/26" in go("nmap", "10.0.0.70/26")
        assert go("ffuf", "http://FUZZ.acme.test")[2] == "http://fuzz.acme.test/FUZZ"  # the host is never fuzzed
        assert "10.0.0.5:2222" in go("sshaudit", "10.0.0.5:2222")

        # a name that points to an excluded address, or nowhere, is not touched
        for tool, spec in runner.TOOLS.items():
            for name in ("vpn2.acme.test", "vpn6.acme.test", "gone.acme.test"):
                free = spec.get("passive") or spec.get("dns_only")
                assert (go(tool, name) is not None) is bool(free), (tool, name)
                assert bool(asked) is not bool(free), (tool, name)
        go("nmap", "vpn2.acme.test")
        assert events[-1] == ("BLOCKED", "nmap refused: vpn2.acme.test points to 10.0.0.1, which is excluded")
        # no lookup for sample mode, for an IP, or when no address is excluded
        go("nmap", "vpn2.acme.test", use_sample=True)
        assert events[-1][0] == "RUN" and not asked
        assert go("nmap", "10.0.0.5") and not asked
        assert go("nmap", "gone.acme.test", eng={"id": 1, "scope": ["*.acme.test", "!vpn.acme.test"]}) and not asked
        # a run that fails has still touched the target, so it is on the timeline
        def hang(argv, **_):
            raise TimeoutExpired(argv, 300)

        def garbage(raw):
            raise SyntaxError("not XML")

        for tool, spec in runner.TOOLS.items():
            for broken in ({"run": hang}, {"parse": garbage}):
                runner.subprocess.run = broken.get("run", fake_run)
                spec["parse"] = broken.get("parse", lambda raw: [])
                try:
                    go(tool, "10.0.0.5")
                except runner.ToolFailed:
                    assert events[-1][0] == "RUN" and " on 10.0.0.5 -> failed: " in events[-1][1], (tool, events[-1])
                else:
                    raise AssertionError(f"{tool} hid a failure")
        runner.subprocess.run = fake_run

        # an old engagement with an exclusion nobody can read says so
        assert go("nmap", "10.0.0.5", eng={"id": 1, "scope": ["10.0.0.0/24", "!10.0.0.*"]}) is None
        assert "cannot be read (!10.0.0.*)" in events[-1][1]
    finally:
        runner.shutil, runner.subprocess, runner.db, runner.TOOLS, runner._addresses = real


def check_new_engagement():
    os.environ["RTC_DB"] = ":memory:"  # importing app opens its DB; keep it off disk
    import app
    before = len(app.engagements())
    try:
        app.new_engagement(app.NewEngagement(name="x", scope=["10.0.0.0/24", "!10.0.0.*"]))
    except app.HTTPException as exc:
        assert exc.status_code == 400 and "!10.0.0.*" in exc.detail and "10.0.0.0/24, " not in exc.detail.split(". ")[0]
    else:
        raise AssertionError("accepted a scope entry it cannot read")
    assert len(app.engagements()) == before
    assert app.new_engagement(app.NewEngagement(name="x", scope=["10.0.0.0/24", "!10.0.0.1-20"]))["scope"][1] == "!10.0.0.1-20"


if __name__ == "__main__":
    check()
    check_parse()
    check_runner()
    check_new_engagement()
    print("test_scope: all passed")
