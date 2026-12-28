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
_IPISH = re.compile(r"0x[0-9a-f]+(\.[0-9a-fx]+)*|[0-9]+(\.[0-9x]+)+")
_DASH = re.compile(r"([0-9]+(?:\.[0-9]+){3})\s*-\s*([0-9]+(?:\.[0-9]+){3}|[0-9]+)")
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
            if net is None or "%" in s:
                raise BadTarget("use an IP range such as 10.0.0.0/28, or a full http:// or https:// URL")
            return Target(str(net), "", str(net))

    if _as_net(authority) is not None and "%" not in authority:  # a bare IP, v4 or v6
        if scheme and ":" in authority:
            raise BadTarget("put an IPv6 address in a URL in [brackets]")
        return Target(authority, "", scheme + authority + rest)
    m = _AUTHORITY.fullmatch(authority)
    host = m[1].strip("[]") if m else ""
    v6 = authority.startswith("[")
    if not m or (_as_net(host) is None if v6 else not (_as_net(host) or _is_host(host))) or int(m[2] or 0) > 65535:
        raise BadTarget("that is not a valid host, IP or URL")
    return Target(host, m[2] or "", scheme + authority + rest)


def _norm(s: str) -> str:
    return s.strip().lower()


def _as_net(s: str):
    """An IP or a range as a network (one IP is a range of one), else None. An IPv4 address
    written as IPv6 (::ffff:10.0.0.1) is the same machine, so it is read as IPv4."""
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        return ipaddress.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def _is_host(s: str) -> bool:
    # A mistyped or shorthand IP is not a name: "10.0.0", "10.0.0.05", "10.0.0.1-20", "10.0.0.x", "0x0a000001".
    # Read as a name it would match nothing, so an exclusion like !10.0.0.x would protect nothing.
    if not _HOST.fullmatch(s) or _IPISH.fullmatch(s):
        return False
    _, dot, last = s.rpartition(".")
    return bool(re.fullmatch(r"[a-z][a-z0-9_-]+", last)) if dot else any(c.isalpha() for c in s)


def _read_entry(entry: str):
    """One scope entry (without "!") as a list of networks, or as a hostname or *.wildcard
    string. None if it is not understood."""
    net = _as_net(entry)
    if net is not None:
        return [net]
    dash = _DASH.fullmatch(entry)
    if dash:  # 10.0.0.1-20 or 10.0.0.1-10.0.0.20
        first, last = dash[1], dash[2]
        if "." not in last:
            last = first.rsplit(".", 1)[0] + "." + last
        try:
            return list(ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
        except ValueError:
            return None
    return entry if _is_host(entry.removeprefix("*.")) else None


def _split(scope: list[str]) -> tuple[list[str], list[str]]:
    """(inclusions, exclusions without the "!"), normalized, empty ones dropped."""
    entries = [_norm(r) for r in scope]
    excluded = [e[1:].strip() for e in entries if e.startswith("!")]
    return [e for e in entries if e and not e.startswith("!")], [e for e in excluded if e]


def unreadable(scope: list[str]) -> list[str]:
    """The entries that are not understood, as typed. An empty exclusion counts."""
    return [r for r in scope if r.strip() and _read_entry(_norm(r).removeprefix("!").strip()) is None]


def is_name(host: str) -> bool:
    """True for a hostname, False for an IP or a range."""
    return _as_net(host) is None


def excludes_addresses(scope: list[str]) -> bool:
    return any(isinstance(_read_entry(e), list) for e in _split(scope)[1])


def is_excluded(target: str, scope: list[str]) -> bool:
    """True if an exclusion covers the target, or if any exclusion is not understood:
    nobody can say what it was meant to protect, so nothing may run."""
    target = _norm(target)
    read = [_read_entry(e) for e in _split(scope)[1]]
    return any(r is None or _matches(target, _as_net(target), r, whole=False) for r in read)


def _matches(target: str, tnet, entry, whole: bool) -> bool:
    """Does one read scope entry cover the target? For a range, `whole` asks for all of it
    (inclusions) and otherwise any overlap counts (exclusions)."""
    if entry is None:
        return False
    if isinstance(entry, list):  # networks: only an IP or range target can match
        return tnet is not None and any(
            tnet.version == net.version and (tnet.subnet_of(net) if whole else tnet.overlaps(net)) for net in entry)
    if tnet is not None:  # hostname / wildcard: only a hostname target can match
        return False
    if entry.startswith("*."):
        return target != entry[2:] and target.endswith(entry[1:])
    return target == entry


def in_scope(target: str, scope: list[str]) -> bool:
    """True iff `target` is covered by an inclusion and by NO exclusion.

    Scope entries may be:
      - an IP            e.g. 10.0.0.5
      - a range          e.g. 10.0.0.0/24, 10.0.0.1-20 or 10.0.0.1-10.0.0.20
      - a hostname       e.g. app.acme.test
      - a wildcard       e.g. *.acme.test  (matches sub.acme.test, NOT the apex acme.test)
      - an exclusion     any of the above prefixed with "!"  e.g. !10.0.0.1, !*.prod.acme.test
                         An exclusion always wins over an inclusion (client said "not that box").
                         One that is not understood blocks everything; an unreadable inclusion
                         is skipped. New engagements refuse both (app.new_engagement).

    A range target (10.0.0.0/28) must lie wholly inside one inclusion and must not
    contain or touch any excluded address.

    A target is matched literally: a hostname is not resolved here. Before a live run
    the runner looks it up and checks its addresses with is_excluded(). IP targets are
    compared numerically, and a malformed IP (e.g. the ambiguous leading-zero
    "10.0.0.05") is rejected, so it fails closed.

    # ponytail: excluding a hostname does not exclude its IP, so list both.
    """
    if not target or not scope:
        return False  # fail closed: no target or no scope means nothing is allowed

    if is_excluded(target, scope):
        return False
    target = _norm(target)
    return any(_matches(target, _as_net(target), _read_entry(e), whole=True) for e in _split(scope)[0])
