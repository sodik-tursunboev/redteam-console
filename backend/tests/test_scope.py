"""Scope gate tests. Run: python tests/test_scope.py (from backend/). No pytest needed."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scope import in_scope  # noqa: E402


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

    print("test_scope: all passed")


if __name__ == "__main__":
    check()
