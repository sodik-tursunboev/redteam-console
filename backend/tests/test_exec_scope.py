"""What the scope gate must refuse to misread. Run: python tests/test_exec_scope.py (from backend/)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scope import BadTarget, in_scope, parse_target, unreadable  # noqa: E402


def check_mistyped_ips():
    """"!10.0.0.x" once passed as the hostname "10.0.0.x": accepted, and it protected nothing."""
    for junk in ("10.0.0.x", "10.0.x.x", "10.x.x.x", "10.0.0.xxx", "10.0.0.X", "10.0.0.n", "10.0.0.1a",
                 "10.0.0.0x1", "0x0a000001", "0x0a.0.0.0x1", "10.0.0.5x"):
        assert unreadable([junk, "!" + junk]) == [junk, "!" + junk], junk
        assert in_scope("10.0.0.5", ["10.0.0.0/24", "!" + junk]) is False, junk
        try:
            parse_target(junk)
        except BadTarget:
            pass
        else:
            raise AssertionError(f"accepted {junk!r} as a host")
    # real names that merely contain numbers stay names
    names = ["dc01", "3com", "x1", "web-01.acme.test", "10.0.0.5.nip.io", "1.10.in-addr.arpa", "1.2.acme.test",
             "10.acme.test", "xn--80ak6aa92e.test", "a.xn--p1ai", "db_1.acme.test", "*.10.acme.test"]
    assert unreadable(names) == []
    assert parse_target("http://1.2.acme.test/").host == "1.2.acme.test"


def check_zone_id():
    """A range is rebuilt from what was read; free text after "%" is not part of an address."""
    for raw in ("2001:db8::5%anything/128", "fe80::1%-oX/128"):
        try:
            got = parse_target(raw)
        except BadTarget:
            pass
        else:
            raise AssertionError(f"{raw!r} reached the tool as {got.text!r}")


if __name__ == "__main__":
    check_mistyped_ips()
    check_zone_id()
    print("test_exec_scope: all passed")
