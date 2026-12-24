"""Scope gate: decide whether a target may be touched. Fails closed.

This is the safety boundary of the whole tool. Nothing reaches a target
without passing in_scope() first (see runner.run_tool). Keep it boring and
well-tested rather than clever.
"""
from __future__ import annotations

import ipaddress
import re
from typing import NamedTuple


class BadTarget(ValueError):
    """The target is not one plain host, URL or IP range."""


class Target(NamedTuple):
    host: str  # what the gate checks: a hostname, an IP, or a whole range
    port: str  # "" when none was given
    text: str  # the target rebuilt from its checked parts


_HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")
_AUTHORITY = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([0-9]{1,5}))?")
_URL = re.compile(r"(https?)://([^/?#]*)([^#]*)(?:#.*)?", re.I)


def parse_target(raw: str) -> Target:
    """Read a target strictly and rebuild it, so the tool gets exactly what is checked.

    Allowed: host[:port], an IP range (10.0.0.0/28), or http(s)://host[:port][/path][?query].
    Anything a tool could read as a different or a second target raises BadTarget: lists,
    logins (user@host), backslashes, spaces, non-ASCII look-alikes, other schemes. The
    messages never repeat the input, because it could hold a password and they are logged.
    """
    s = (raw or "").strip()
    if not s:
        raise BadTarget("no target given")
    if not all("!" <= c <= "~" for c in s) or "\\" in s or "," in s:
        raise BadTarget("give one target, without spaces, commas, backslashes or non-ASCII characters "
                        "(in a URL, percent-encode them)")

    url = _URL.fullmatch(s)
    if url:
        scheme, authority, rest = url[1].lower() + "://", url[2].lower(), url[3]
        if "@" in authority:
            raise BadTarget("a login in the URL is not allowed")
        if rest and not rest.startswith("/"):
            rest = "/" + rest
    else:
        scheme, authority, rest = "", s.lower(), ""
        if "/" in s:
            net = _as_net(authority)
            if net is None:
                raise BadTarget("use an IP range such as 10.0.0.0/28, or a full http:// or https:// URL")
            return Target(str(net), "", str(net))

    if _as_net(authority) is not None and "%" not in authority:  # a bare IP, v4 or v6
        if scheme and ":" in authority:
            raise BadTarget("put an IPv6 address in a URL in [brackets]")
        return Target(authority, "", scheme + authority + rest)
    m = _AUTHORITY.fullmatch(authority)
    host = m[1].strip("[]") if m else ""
    v6 = authority.startswith("[")
    if not m or (_as_net(host) is None if v6 else not _HOST.fullmatch(host)) or int(m[2] or 0) > 65535:
        raise BadTarget("that is not a valid host, IP or URL")
    return Target(host, m[2] or "", scheme + authority + rest)


def _norm(s: str) -> str:
    return s.strip().lower()


def _as_net(s: str):
    """An IP or a range as a network (one IP is a range of one), else None."""
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def _matches(target: str, tnet, entry: str, whole: bool) -> bool:
    """Does one normalized scope entry cover the target? For a range, `whole` asks for
    all of it (inclusions) and otherwise any overlap counts (exclusions)."""
    enet = _as_net(entry)
    if enet is not None:  # IP or CIDR entry: only an IP or range target can match
        if tnet is None or tnet.version != enet.version:
            return False
        return tnet.subnet_of(enet) if whole else tnet.overlaps(enet)

    # hostname / wildcard entry: only a hostname target can match
    if tnet is not None or "/" in entry:  # a junk CIDR never matches
        return False
    if entry.startswith("*."):
        base = entry[2:]
        return target != base and target.endswith("." + base)
    return target == entry


def in_scope(target: str, scope: list[str]) -> bool:
    """True iff `target` is covered by an inclusion and by NO exclusion.

    Scope entries may be:
      - an IP            e.g. 10.0.0.5
      - a CIDR           e.g. 10.0.0.0/24
      - a hostname       e.g. app.acme.test
      - a wildcard       e.g. *.acme.test  (matches sub.acme.test, NOT the apex acme.test)
      - an exclusion     any of the above prefixed with "!"  e.g. !10.0.0.1, !*.prod.acme.test
                         An exclusion always wins over an inclusion (client said "not that box").

    A range target (10.0.0.0/28) must lie wholly inside one inclusion and must not
    contain or touch any excluded address.

    A target is matched literally. A hostname target is NOT resolved to an IP
    here, so a poisoned DNS answer can't smuggle an out-of-scope IP past this
    check. IP targets are compared numerically, and a malformed IP (e.g. the
    ambiguous leading-zero "10.0.0.05") is rejected, so it fails closed.

    # ponytail: literal match only — excluding a hostname does not exclude its IP,
    #           so list both. Resolve-then-pin-IP belongs in the runner, not here.
    """
    if not target or not scope:
        return False  # fail closed: no target or no scope means nothing is allowed

    target = _norm(target)
    tnet = _as_net(target)
    entries = [e for e in (_norm(r) for r in scope) if e]
    excluded = [e[1:].strip() for e in entries if e.startswith("!")]
    included = [e for e in entries if not e.startswith("!")]

    if any(_matches(target, tnet, e, whole=False) for e in excluded if e):
        return False
    return any(_matches(target, tnet, e, whole=True) for e in included)
