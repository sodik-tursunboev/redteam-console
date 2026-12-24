"""Scope gate tests. Run: python tests/test_scope.py (from backend/). No pytest needed."""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import runner  # noqa: E402
from scope import BadTarget, in_scope, parse_target  # noqa: E402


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
    "http://\uff56pn.acme.test/", "10.0.0.5:99999", "10.0.0.5:", "http://2001:db8::1/", "[10.0.0.5]x",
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

    real = runner.shutil, runner.subprocess, runner.db, runner.TOOLS
    runner.shutil = SimpleNamespace(which=lambda name: name)
    runner.subprocess = SimpleNamespace(run=fake_run)
    runner.db = SimpleNamespace(add_event=lambda conn, eid, kind, text: events.append((kind, text)))
    runner.TOOLS = {name: {**spec, "parse": lambda raw: []} for name, spec in runner.TOOLS.items()}
    eng = {"id": 1, "scope": ["10.0.0.0/24", "*.acme.test", "!10.0.0.1", "!vpn.acme.test"]}
    conn = SimpleNamespace(commit=lambda: None)

    def go(tool, target):
        launched.clear()
        try:
            runner.run_tool(conn, eng, tool, target, wordlist="words", creds="u:p", approved=True)
        except runner.OutOfScope:
            assert events[-1][0] == "BLOCKED" and "hunter2" not in events[-1][1]
            return None
        return launched[0]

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
    finally:
        runner.shutil, runner.subprocess, runner.db, runner.TOOLS = real


if __name__ == "__main__":
    check()
    check_parse()
    check_runner()
    print("test_scope: all passed")
