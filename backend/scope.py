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


def in_scope(target: str, scope: list[str]) -> bool:
    """True iff `target` is covered by at least one entry in `scope`.

    Scope entries may be:
      - an IP            e.g. 10.0.0.5
      - a CIDR           e.g. 10.0.0.0/24
      - a hostname       e.g. app.acme.test
      - a wildcard       e.g. *.acme.test  (matches sub.acme.test, NOT the apex acme.test)

    A target is matched literally. A hostname target is NOT resolved to an IP
    here, so a poisoned DNS answer can't smuggle an out-of-scope IP past this
    check. IP targets are compared numerically, and a malformed IP (e.g. the
    ambiguous leading-zero "10.0.0.05") is rejected, so it fails closed.

    # ponytail: literal match only; resolve-then-pin-IP belongs in the runner,
    #           not in the gate. Upgrade there if/when we dial real targets.
    """
    if not target or not scope:
        return False  # fail closed: no target or no scope means nothing is allowed

    target = _norm(target)
    tip = _as_ip(target)

    for raw in scope:
        entry = _norm(raw)
        if not entry:
            continue

        if "/" in entry:  # CIDR
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if tip is not None and tip in net:
                return True
            continue

        eip = _as_ip(entry)
        if eip is not None:  # single IP entry — only an IP target can match
            if tip is not None and tip == eip:
                return True
            continue

        # hostname / wildcard entry — only a hostname target can match
        if tip is not None:
            continue
        if entry.startswith("*."):
            base = entry[2:]
            if target != base and target.endswith("." + base):
                return True
            continue
        if target == entry:
            return True

    return False
