"""Engagement intelligence: the reasoning layer on top of the tool outputs.

Everything else in this console runs a tool and records rows. This module READS
the whole workspace at once — services, findings, credentials, vulnerabilities,
the AD graph and its attack paths — and correlates across them to answer the
question an operator actually asks: *what do I do next, and why?*

It produces three things, all pure functions of the workspace (no DB, no I/O):

  - next moves  : a ranked, evidence-cited list of recommended actions. Each
                  chains facts from more than one tool (e.g. "validated SMB cred
                  + 4 other hosts expose SMB -> spray for lateral movement").
  - reachability: the transitive blast radius of each owned principal in the
                  AD graph (what an owned account can ultimately reach).
  - host risk   : a prioritisation score per host so effort goes where it counts.

It only ever recommends running the console's own AUTHORISED tools or ingesting
operator data — it never emits exploit code, payloads, or commands to evade
detection. Recommendations are leads to validate, not a push-button exploit.
"""
from __future__ import annotations

import re
from collections import deque

import attackpaths
import scope as scopegate

# service -> the TCP ports that expose it (for "where else can this reach?")
PROTO_PORTS = {"smb": {445, 139}, "winrm": {5985, 5986}, "ssh": {22},
               "ldap": {389, 636}, "mssql": {1433}, "rdp": {3389}, "ftp": {21}}
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888}
WEB_TOOLS = {"nuclei", "nikto", "ffuf", "feroxbuster", "whatweb", "httpx",
             "wpscan", "dalfox", "sqlmap", "arjun", "gowitness", "zap"}
SMB_TOOLS = {"smbmap", "enum4linux", "netexec"}
SSH_TOOLS = {"sshaudit"}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _is_ip(name: str) -> bool:
    return ":" in name or name.replace(".", "").isdigit()


def _host_keys(names) -> set[str]:
    """What a host answers to: its full names, their short forms, and "~web01" for a name known
    only in the short form (which then also stands for web01.acme.test)."""
    names = {(n or "").strip().lower() for n in names} - {""}
    return names | {n.split(".")[0] for n in names if not _is_ip(n)} | {"~" + n for n in names if "." not in n}


def _toks(host: dict) -> set[str]:
    return _host_keys([host.get("address"), *(host.get("hostnames") or [])])


def _names(value: str | None) -> set[str]:
    """The hosts a tool's host field names: "http://web.acme.test:80/x", "10.0.0.5:443" or
    testssl's "web.acme.test/10.0.0.5"."""
    v = str(value or "").strip().lower()
    parts = [re.split(r"[/?#]", v.split("://", 1)[1])[0]] if "://" in v else v.split("/")
    out = set()
    for p in parts:
        if p.startswith("["):
            p = p[1:].split("]")[0]
        elif p.count(":") == 1:
            p = p.split(":")[0]
        out.add(p)
    return out - {""}


def _refs(value: str | None) -> set[str]:
    """Keys that meet _host_keys() exactly when the field means that host. Never a substring:
    10.0.0.1 is not 10.0.0.10."""
    names = _names(value)
    return names | {"~" + n.split(".")[0] for n in names if not _is_ip(n)}


def _by_host(rows: list[dict]) -> dict[str, list[dict]]:
    """Index rows by the keys of their host field, so matching stays linear."""
    idx: dict[str, list[dict]] = {}
    for r in rows:
        for k in _refs(r.get("host")):
            idx.setdefault(k, []).append(r)
    return idx


def _on(idx: dict[str, list[dict]], toks: set[str]) -> list[dict]:
    return list({id(r): r for t in toks for r in idx.get(t, [])}.values())


def _allowed(names, scope: list[str]) -> str | None:
    """The name to give a tool, or None: the gate would refuse this host, so it is not suggested."""
    names = [n for n in names if n]
    if any(scopegate.is_excluded(n, scope) for n in names):
        return None
    return next((n for n in names if scopegate.in_scope(n, scope)), None)


def reachable(edges, sources) -> set[str]:
    """Transitive set of nodes reachable from any source over directed edges."""
    adj: dict[str, list[str]] = {}
    for src, dst, etype in edges:
        if etype not in attackpaths.NOT_A_STEP:
            adj.setdefault(src, []).append(dst)
    seen: set[str] = set()
    q = deque(sources)
    while q:
        n = q.popleft()
        for nxt in adj.get(n, []):
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return seen


def _reach_all(edges, sources) -> tuple[dict[str, int], dict[str, int]]:
    """reachable() for every source at once: ({node: bitmask of what it reaches}, {node: its bit}).

    Tarjan's strongly connected components: nodes on one cycle share a set, and each component
    adds up the finished sets of those it leads to. After a domain dump there are thousands of
    owned accounts, and one search each would take minutes on every refresh."""
    adj: dict[str, list[str]] = {}
    for src, dst, etype in edges:
        if etype not in attackpaths.NOT_A_STEP:
            adj.setdefault(src, []).append(dst)
    order: dict[str, int] = {}
    low: dict[str, int] = {}
    mask: dict[str, int] = {}       # set once a node's component is finished
    bit: dict[str, int] = {}
    stack: list[str] = []
    for root in sources:
        work = [] if root in order else [(root, None)]
        while work:
            n, it = work.pop()
            if it is None:
                order[n] = low[n] = len(order)
                stack.append(n)
                it = iter(adj.get(n, ()))
            for m in it:
                if m not in order:
                    work += [(n, it), (m, None)]
                    break
                if m not in mask:
                    low[n] = min(low[n], order[m])
            else:
                if low[n] == order[n]:
                    comp = stack[stack.index(n):] if stack[-1] != n else [n]
                    del stack[-len(comp):]
                    total = 0
                    for c in comp:
                        bit[c] = len(bit)
                        mask[c] = 0
                    for d in {d for c in comp for d in adj.get(c, ())}:
                        total |= mask[d] | 1 << bit[d]
                    for c in comp:
                        mask[c] = total
                if work:
                    up = work[-1][0]
                    low[up] = min(low[up], low[n])
    return mask, bit


def _svc_ports(host: dict) -> set[int]:
    return {s.get("port") for s in host.get("services") or [] if s.get("port")}


def _svc_blob(host: dict) -> str:
    return " ".join((s.get("service") or "") for s in host.get("services") or []).lower()


def analyze(ws: dict, edges, paths, nodes, scope) -> dict:
    """Correlate the whole workspace into next moves + reachability + host risk."""
    hosts = ws.get("hosts", [])
    findings = ws.get("findings", [])
    creds = ws.get("credentials", [])
    vulns = ws.get("vulnerabilities", [])
    endpoints = ws.get("endpoints", [])
    targets = {id(h): _allowed([h.get("address"), *(h.get("hostnames") or [])], scope) for h in hosts}
    host_of = {t: h for h in reversed(hosts) for t in _toks(h)}
    findings_on, creds_on = _by_host(findings), _by_host(creds)
    owned = [n["name"] for n in nodes if n.get("owned")]
    high_value = {n["name"] for n in nodes if n.get("high_value")}

    moves: list[dict] = []

    def move(cat, sev, prio, title, rationale, evidence, action, attack=None):
        moves.append({"category": cat, "severity": sev, "priority": int(max(0, min(100, prio))),
                      "title": title, "rationale": rationale, "evidence": evidence,
                      "action": action, "attack": attack})

    # --- A. exploitable exposure: a real CVE on a host we can see -------------
    # Chains vuln <-> host <-> (foothold?) — a critical CVE on a host we already
    # have a credential for is a confirmed, reachable target, not just a lead.
    for v in vulns:
        cvss = v.get("cvss") or 0
        if cvss < 7:
            continue
        vnames = _names(v.get("host"))
        same = next((host_of[k] for k in _refs(v.get("host")) if k in host_of), None)
        footheld = bool(_on(creds_on, _toks(same) if same else _host_keys(vnames)))
        in_scope = (targets[id(same)] if same else _allowed(vnames, scope)) is not None
        sev = "critical" if cvss >= 9 else "high"
        prio = min(96, int(cvss * 9) + (12 if footheld else 0))
        chain = " You already hold a credential on this host — confirmed reachable." if footheld else ""
        move("exposure", sev, prio,
             f"Exploitable: {v.get('cve')} on {v.get('host')}",
             f"{v.get('title') or v.get('cve')} (CVSS {cvss}) affects {v.get('service') or 'a discovered service'}.{chain}",
             [v.get("cve"), v.get("host"), v.get("service")],
             f"Validate {v.get('cve')} against {v.get('host')} (nuclei / targeted check) before reporting as confirmed."
             if in_scope else
             f"{v.get('host')} is not a target in the engagement scope: do not test it. Report {v.get('cve')} from the "
             "scan data, or have the scope extended first.",
             {"id": "T1190", "name": "Exploit Public-Facing Application"})

    # --- B. credential -> lateral spray surface ------------------------------
    # For each protocol we have ANY validated cred on, how many OTHER hosts expose
    # it that we don't yet own? That set is the lateral-movement surface.
    proto_creds: dict[str, list[dict]] = {}
    for c in creds:
        proto_creds.setdefault((c.get("protocol") or "smb").lower(), []).append(c)
    for proto, pcreds in proto_creds.items():
        ports = PROTO_PORTS.get(proto)
        if not ports:
            continue
        have = set().union(*(_refs(c.get("host")) for c in pcreds))
        surface = [h for h in hosts if (_svc_ports(h) & ports)
                   and not (have & _toks(h)) and targets[id(h)]]
        if not surface:
            continue
        admin = any(c.get("admin") for c in pcreds)
        user = next((c["username"] for c in pcreds), "a user")
        prio = 72 if admin else 56
        move("lateral", "high" if admin else "medium", prio,
             f"Spray validated {proto.upper()} credential across {len(surface)} host(s)",
             f"Credential '{user}' authenticates over {proto.upper()}"
             f"{' with admin rights' if admin else ''}; {len(surface)} further host(s) expose {proto.upper()} "
             f"and are not yet compromised. Reuse is the fastest lateral path.",
             [f"{user} ({proto})"] + [targets[id(h)] for h in surface[:6]],
             f"netexec {proto} against: {', '.join(targets[id(h)] for h in surface[:6])}"
             + (" …" if len(surface) > 6 else "") + " (creds are tested, never stored).",
             {"id": "T1021", "name": "Remote Services / Valid Accounts"})

    # --- C. owned -> attack path -> high value (the headline objective) -------
    # Ties Foothold (owned-from-creds) -> Identity (graph) -> Priv-esc (path).
    for p in paths[:4]:
        start, target = p["path"][0], p["path"][-1]
        edge_types = [p["path"][i] for i in range(1, len(p["path"]), 2)]
        sev = "critical"
        prio = max(80, 97 - p["length"] * 3)          # shorter paths rank higher
        machines = [n for n in p["path"][0::2] if "@" not in n]   # users and groups are name@domain
        off = [n for n in machines if any(
            scopegate.is_excluded(x, scope) for x in [n, *_names((host_of.get(n.lower()) or {}).get("address"))])]
        move("privesc", sev, prio,
             f"Privilege-escalation path: {start.split('@')[0]} → {target.split('@')[0]} ({p['length']} hops)",
             f"Owned principal {start} (owned via a validated credential) reaches high-value "
             f"{target} through {' → '.join(edge_types)}. This is a direct route to domain-level access.",
             [start, *edge_types, target],
             f"Walk the chain {' → '.join(edge_types)} from {start.split('@')[0]} to reach {target.split('@')[0]}."
             if not off else
             f"Do not walk it: {', '.join(off)} is excluded from the scope. Report the path from the collected data.",
             _edge_attack(edge_types))

    # --- D. admin credential but no AD map (coverage gap) --------------------
    if any(c.get("admin") for c in creds) and not nodes:
        who = next((c for c in creds if c.get("admin")), {})
        move("coverage", "high", 66,
             "You hold admin, but the AD graph is empty",
             f"Admin credential '{who.get('username')}' on {who.get('host')} works, but no "
             f"identity graph is loaded — you can't see what it reaches or plan privilege escalation.",
             [f"{who.get('username')} (admin)", who.get("host")],
             "Run SharpHound with these creds and ingest the collection (Identity / AD → Sample AD / your export).",
             {"id": "T1087", "name": "Account Discovery"})

    # --- E. attack surface discovered but not yet enumerated -----------------
    for h in hosts:
        target = targets[id(h)]
        if not target:
            continue
        ports, blob = _svc_ports(h), _svc_blob(h)
        ran = {f.get("tool") for f in _on(findings_on, _toks(h))}
        covered = ran.intersection
        if ((ports & WEB_PORTS) or "http" in blob) and not covered(WEB_TOOLS):
            move("coverage", "medium", 46,
                 f"Web surface on {h['address']} not yet enumerated",
                 f"{h['address']} exposes HTTP but no web tool has reported on it — unmeasured attack surface.",
                 [h["address"]] + sorted(f"{s['port']}/{s['proto']}" for s in h["services"] if s["port"] in WEB_PORTS),
                 f"Run nuclei + ffuf (and nikto) against {target}.",
                 {"id": "T1595", "name": "Active Scanning"})
        if (ports & {445, 139} or "microsoft-ds" in blob or "netbios" in blob) and not covered(SMB_TOOLS):
            move("coverage", "medium", 42,
                 f"SMB on {h['address']} not yet enumerated",
                 f"{h['address']} exposes SMB (445/139) but no SMB enumeration has reported on it — shares, users and "
                 f"null-session data are unmeasured.",
                 [h["address"]],
                 f"Run smbmap / enum4linux-ng against {target}.",
                 {"id": "T1135", "name": "Network Share Discovery"})
        if (22 in ports or "ssh" in blob) and not covered(SSH_TOOLS):
            move("coverage", "low", 34,
                 f"SSH on {h['address']} not config-reviewed",
                 f"{h['address']} exposes SSH but ssh-audit has not reported on it — weak kex/ciphers and banner CVEs are unknown.",
                 [h["address"]],
                 f"Run ssh-audit against {target}.",
                 {"id": "T1046", "name": "Network Service Discovery"})

    # --- F. roastable accounts -> offline crack -> reuse ---------------------
    roast = [f for f in findings if "roast" in (f.get("name") or "").lower()]
    if roast:
        move("creds", "medium", 60,
             f"{len(roast)} roastable account(s) — crack offline, then reuse",
             "Kerberoast / AS-REP tickets can be cracked offline with zero target noise; a cracked service "
             "account often unlocks new lateral and privilege-escalation options.",
             [r.get("name") for r in roast[:5]],
             "Crack the tickets offline, then import the hashcat potfile (count only) and spray any recovered account.",
             {"id": "T1558", "name": "Steal or Forge Kerberos Tickets"})

    # --- G. unauthenticated dangerous endpoint -------------------------------
    for ep in endpoints:
        risky = (ep.get("method") in {"POST", "PUT", "DELETE"}) or any(
            k in (ep.get("path") or "").lower() for k in ("admin", "internal", "debug"))
        if not ep.get("auth") and risky and ep.get("source") != "arjun":   # arjun does not look at auth
            move("exposure", "medium", 58,
                 f"Unauthenticated {ep.get('method')} {ep.get('path')}",
                 "A state-changing or sensitive endpoint is reachable without authentication — a likely "
                 "authorization-bypass or injection target.",
                 [f"{ep.get('method')} {ep.get('path')}", "params: " + ", ".join(ep.get("params") or []) or "—"],
                 f"Test {ep.get('path')} for authz bypass / injection (arjun, then sqlmap/dalfox with write-approval).",
                 {"id": "T1190", "name": "Exploit Public-Facing Application"})

    # --- H. persistence hygiene ---------------------------------------------
    # (persistence is passed in via ws for a single source of truth)
    persist = ws.get("persistence") or {}
    if persist.get("overdue"):
        move("cleanup", "high", 69,
             f"{persist['overdue']} persistence item(s) OVERDUE (>24h)",
             "Anything left on a target past the agreed window is an operational and legal liability — "
             "and the report fails safe by flagging it.",
             [it.get("mechanism") for it in persist.get("items", []) if it.get("overdue")][:5],
             "Remove each overdue item on its target, then mark it removed in the Persistence register.",
             {"id": "T1070", "name": "Indicator Removal"})

    moves.sort(key=lambda m: (-m["priority"], m["title"]))

    # --- reachability (blast radius) per owned principal ---------------------
    reach = []
    mask, bit = _reach_all(edges, owned)
    hv = [(t, bit[t]) for t in sorted(high_value) if t in bit]
    for o in owned:
        reach.append({"principal": o, "reaches": mask[o].bit_count(),
                      "hits_high_value": [t for t, b in hv if mask[o] >> b & 1]})
    reach.sort(key=lambda x: -x["reaches"])

    host_risk = _host_risk(hosts, findings_on, creds_on, _by_host(vulns), paths)
    for row, h in zip(host_risk, hosts):
        row["in_scope"] = targets[id(h)] is not None
    host_risk.sort(key=lambda x: -x["score"])

    crit = sum(1 for m in moves if m["severity"] == "critical")
    high = sum(1 for m in moves if m["severity"] == "high")
    posture = ("Critical" if crit else "High" if high else
               "Elevated" if moves else "Baseline")
    return {
        "summary": {"posture": posture, "moves": len(moves),
                    "critical": crit, "high": high,
                    "top_move": moves[0]["title"] if moves else None},
        "moves": moves, "reachability": reach, "hosts": host_risk,
    }


def _edge_attack(edge_types) -> dict:
    e = set(edge_types)
    if "DCSync" in e:
        return {"id": "T1003.006", "name": "DCSync"}
    if any(x.startswith("ADCS") for x in e):
        return {"id": "T1649", "name": "Steal or Forge Authentication Certificates"}
    if "AllowedToAct" in e:
        return {"id": "T1098", "name": "Account Manipulation (RBCD)"}
    if e - {"MemberOf", "HasSession", "AdminTo"}:   # some control over another object
        return {"id": "T1098", "name": "Account Manipulation"}
    if "HasSession" in e:
        return {"id": "T1550", "name": "Use Alternate Authentication Material"}
    if "AdminTo" in e:
        return {"id": "T1021", "name": "Remote Services"}
    return {"id": "T1078", "name": "Valid Accounts"}


def _host_risk(hosts, findings_on, creds_on, vulns_on, paths) -> list[dict]:
    """Per-host 0-100 risk score so effort is prioritised, in the order of hosts. Explains the top driver."""
    path_labels: set[str] = set()
    for p in paths:
        for node in p["path"][0::2]:
            path_labels.add(node.split("@")[0].split(".")[0].lower())

    out = []
    for h in hosts:
        toks = _toks(h)
        f_here = _on(findings_on, toks)
        v_here = _on(vulns_on, toks)
        has_cred = bool(_on(creds_on, toks))
        on_path = bool(path_labels & {t.split(".")[0] for t in toks})
        max_cvss = max([v.get("cvss") or 0 for v in v_here], default=0)
        sevw = sum({"critical": 14, "high": 8, "medium": 3, "low": 1}.get(f.get("severity"), 0) for f in f_here)
        drivers = {
            "CVSS exposure": max_cvss * 6,
            "findings": sevw,
            "foothold (creds)": 18 if has_cred else 0,
            "on an attack path": 22 if on_path else 0,
            "service exposure": len(h.get("services") or []) * 2,
        }
        score = min(100, int(sum(drivers.values())))
        top = max(drivers, key=drivers.get) if score else "—"
        out.append({"host": h["address"], "score": score, "top_driver": top,
                    "services": len(h.get("services") or []), "max_cvss": max_cvss or None,
                    "foothold": has_cred, "on_path": on_path,
                    "findings": len(f_here)})
    return out
