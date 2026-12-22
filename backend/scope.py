"""Scope gate: decide whether a target may be touched. Fails closed.

This is the safety boundary of the whole tool. Nothing reaches a target
without passing in_scope() first (see runner.run_tool). Keep it boring and
well-tested rather than clever.
"""
from __future__ import annotations

import ipaddress


def _norm(s: str) -> str:
    return s.strip().lower()


def _as_ip(s: str):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def _matches(target: str, tip, entry: str) -> bool:
    """Does one normalized scope entry cover the normalized target?"""
    if "/" in entry:  # CIDR
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False  # junk entry never matches
        return tip is not None and tip in net

    eip = _as_ip(entry)
    if eip is not None:  # single IP entry — only an IP target can match
        return tip is not None and tip == eip

    # hostname / wildcard entry — only a hostname target can match
    if tip is not None:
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
    tip = _as_ip(target)
    entries = [e for e in (_norm(r) for r in scope) if e]
    excluded = [e[1:].strip() for e in entries if e.startswith("!")]
    included = [e for e in entries if not e.startswith("!")]

    if any(_matches(target, tip, e) for e in excluded if e):
        return False
    return any(_matches(target, tip, e) for e in included)
