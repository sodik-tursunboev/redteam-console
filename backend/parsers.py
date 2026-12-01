"""Pure parsers: a tool's raw output -> plain dicts for the workspace store.

No network, no DB, no filesystem here. That keeps them trivially testable
against the saved fixtures in samples/ (see tests/test_parsers.py).
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET


def parse_nmap_xml(data: str | bytes) -> list[dict]:
    """nmap -oX output -> [{address, hostnames, services:[{port,proto,service,product,version}]}].

    Skips hosts that are down and ports that aren't open.
    # ponytail: stdlib ElementTree is fine for nmap's OWN output; if we ever
    #           parse XML from a third party, switch to defusedxml.
    """
    root = ET.fromstring(data)
    hosts: list[dict] = []

    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") == "down":
            continue

        address = None
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                address = a.get("addr")
                break
        if not address:
            continue

        hostnames = [hn.get("name") for hn in h.findall("hostnames/hostname") if hn.get("name")]

        services = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            services.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol") or "tcp",
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
            })

        hosts.append({"address": address, "hostnames": hostnames, "services": services})

    return hosts


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def parse_nuclei_jsonl(data: str) -> list[dict]:
    """nuclei -jsonl output (one JSON object per line) -> finding dicts.

    Tolerant: a malformed line is skipped, not fatal. Sorted most severe first.
    """
    out: list[dict] = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info") or {}
        out.append({
            "template": o.get("template-id") or o.get("templateID"),
            "name": info.get("name"),
            "severity": (info.get("severity") or "unknown").lower(),
            "host": o.get("host"),
            "matched_at": o.get("matched-at") or o.get("matched_at"),
        })
    out.sort(key=lambda f: _SEV_ORDER.get(f["severity"], 9))
    return out


def parse_ffuf_json(data: str) -> list[dict]:
    """ffuf -of json output -> finding dicts (one per discovered path).

    Content discovery isn't a vuln by itself, so everything is low/info: a
    reachable 2xx/3xx is marked 'low' (worth a look), the rest 'info'.
    """
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    out: list[dict] = []
    for r in o.get("results", []):
        status = r.get("status")
        path = (r.get("input") or {}).get("FUZZ") or r.get("url", "")
        out.append({
            "template": f"{status} · {r.get('length')}b",
            "name": path,
            "severity": "low" if status in (200, 204, 301, 302, 307) else "info",
            "host": r.get("host"),
            "matched_at": r.get("url"),
        })
    return out


# a validated-credential line, e.g.:  SMB  10.10.10.12  445  DC01  [+] acme.test\alice:Password1! (Pwn3d!)
_NXC_CRED = re.compile(r"\[\+\]\s+(?:(?P<domain>[^\\/\s:]+)[\\/])?(?P<user>[^:\s]+):")


def parse_netexec(data: str) -> list[dict]:
    """NetExec/CrackMapExec output -> VALIDATED credential dicts.

    Only lines marking a successful auth ("[+]") are kept. The password is
    deliberately NOT captured — we record which user works on which host, never
    the secret itself. Admin access is flagged from the "(Pwn3d!)" marker.
    """
    out: list[dict] = []
    for line in data.splitlines():
        if "[+]" not in line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        m = _NXC_CRED.search(line)
        if not m:
            continue
        out.append({
            "protocol": parts[0].lower(),
            "host": parts[1],
            "domain": m.group("domain"),
            "user": m.group("user"),
            "admin": "pwn3d" in line.lower(),
            "valid": True,
        })
    return out


_HV_NAMES = ("DOMAIN ADMINS", "ENTERPRISE ADMINS", "DOMAIN CONTROLLERS",
             "ADMINISTRATORS@", "SCHEMA ADMINS")
_SH_TYPES = {"users": "User", "groups": "Group", "computers": "Computer",
             "domains": "Domain", "ous": "OU", "gpos": "GPO", "containers": "Container"}


def _hv_by_name(name: str) -> bool:
    n = (name or "").upper()
    return any(h in n for h in _HV_NAMES)


def parse_sharphound(data: str) -> dict:
    """SharpHound/BloodHound JSON -> {"nodes": [...], "edges": [...]}.

    Accepts either a combined object with users/groups/computers keys, or a
    single collector file of the {"data": [...], "meta": {"type": ...}} shape.
    Edges are resolved from SIDs to names: MemberOf (group members), ACL rights
    (Aces: GenericAll/WriteDacl/Owns/...), and AdminTo (computer LocalAdmins).
    # ponytail: a documented subset of the schema — enough for attack-path
    #           reasoning; add edge kinds as needed for a specific collector.
    """
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return {"nodes": [], "edges": []}

    buckets = []  # (ntype, [objects])
    if isinstance(o, dict) and "data" in o and "meta" in o:
        t = (o.get("meta") or {}).get("type", "")
        buckets.append((_SH_TYPES.get(t, (t or "node").capitalize()), o.get("data") or []))
    elif isinstance(o, dict):
        for key, ntype in _SH_TYPES.items():
            sub = o.get(key)
            if isinstance(sub, dict) and "data" in sub:
                buckets.append((ntype, sub["data"] or []))

    sid2name: dict[str, str] = {}
    nodes: list[dict] = []
    objs: list[tuple[str, dict, str]] = []
    for ntype, arr in buckets:
        for obj in arr:
            props = obj.get("Properties") or {}
            sid = obj.get("ObjectIdentifier")
            name = props.get("name") or sid
            if not name:
                continue
            if sid:
                sid2name[sid] = name
            nodes.append({
                "ntype": ntype, "name": name, "sid": sid,
                "high_value": bool(props.get("highvalue")) or _hv_by_name(name),
                "props": {"enabled": props.get("enabled"),
                          "spn": bool(props.get("hasspn") or props.get("serviceprincipalnames"))},
            })
            objs.append((ntype, obj, name))

    edges: list[dict] = []
    for ntype, obj, name in objs:
        for m in (obj.get("Members") or []):
            src = sid2name.get(m.get("ObjectIdentifier"))
            if src and src != name:
                edges.append({"src": src, "dst": name, "etype": "MemberOf"})
        for ace in (obj.get("Aces") or []):
            src = sid2name.get(ace.get("PrincipalSID"))
            right = ace.get("RightName")
            if src and right and src != name:
                edges.append({"src": src, "dst": name, "etype": right})
        la = obj.get("LocalAdmins")
        results = la.get("Results") if isinstance(la, dict) else la
        for a in (results or []):
            src = sid2name.get(a.get("ObjectIdentifier"))
            if src and src != name:
                edges.append({"src": src, "dst": name, "etype": "AdminTo"})
        # Sessions: a user logged into this computer. Own the box -> reach the user.
        sess = obj.get("Sessions")
        sresults = sess.get("Results") if isinstance(sess, dict) else sess
        for s in (sresults or []):
            dst = sid2name.get(s.get("UserSID") or s.get("ObjectIdentifier"))
            if dst and dst != name:
                edges.append({"src": name, "dst": dst, "etype": "HasSession"})
        # AllowedToAct = resource-based constrained delegation: principal can take over this computer.
        ata = obj.get("AllowedToAct")
        aresults = ata.get("Results") if isinstance(ata, dict) else ata
        for a in (aresults or []):
            src = sid2name.get(a.get("ObjectIdentifier"))
            if src and src != name:
                edges.append({"src": src, "dst": name, "etype": "AllowedToAct"})

    seen, uniq = set(), []
    for e in edges:
        k = (e["src"], e["dst"], e["etype"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)

    # Derive DCSync: a principal with BOTH replication rights on a target can dump
    # every hash. Collapse the two raw rights into one DCSync edge.
    repl: dict[tuple[str, str], set] = {}
    for e in uniq:
        if e["etype"] in ("GetChanges", "GetChangesAll"):
            repl.setdefault((e["src"], e["dst"]), set()).add(e["etype"])
    dcsync = {pair for pair, rights in repl.items() if {"GetChanges", "GetChangesAll"} <= rights}
    final = [e for e in uniq
             if not (e["etype"] in ("GetChanges", "GetChangesAll") and (e["src"], e["dst"]) in dcsync)]
    for src, dst in dcsync:
        final.append({"src": src, "dst": dst, "etype": "DCSync"})

    return {"nodes": nodes, "edges": final}


def _principal_to_name(p: str) -> str:
    """'ACME.TEST\\Help Desk' -> 'HELP DESK@ACME.TEST'. Leaves 'x@y' and bare names alone."""
    p = (p or "").strip()
    if "\\" in p:
        dom, name = p.split("\\", 1)
        return f"{name}@{dom}".upper()
    return p.upper()


def parse_certipy(data: str) -> dict:
    """certipy 'find' JSON -> {"edges": [...], "findings": [...]} for ADCS ESC abuse.

    Each vulnerable template yields a critical finding and, per enrollee, an attack
    edge enrollee -ADCS-ESCx-> Domain Admins (ESC1/4/etc. let the enrollee obtain a
    certificate as any principal).
    # ponytail: ESC -> Domain Admins is a modeling shortcut; a full model would
    #           route via the CA and the specific template. Enough for path reasoning.
    """
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return {"edges": [], "findings": []}
    templates = o.get("Certificate Templates") or o.get("certificate_templates") or []
    edges, findings = [], []
    for tmpl in templates:
        tname = tmpl.get("Template Name") or tmpl.get("name") or "?"
        rights = tmpl.get("Enrollment Rights") or []
        for esc, desc in (tmpl.get("Vulnerabilities") or {}).items():
            findings.append({
                "name": f"ADCS {esc}: template {tname}",
                "severity": "critical", "host": None,
                "matched_at": desc if isinstance(desc, str) else esc,
                "template": esc,
            })
            for r in rights:
                src = _principal_to_name(r)
                domain = src.split("@")[-1] if "@" in src else "ACME.TEST"
                edges.append({"src": src, "dst": f"DOMAIN ADMINS@{domain}", "etype": f"ADCS-{esc}"})
    return {"edges": edges, "findings": findings}
