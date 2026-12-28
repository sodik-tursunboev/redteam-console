"""Pure parsers: a tool's raw output -> plain dicts for the workspace store.

No network, no DB, no filesystem here. That keeps them trivially testable
against the saved fixtures in samples/ (see tests/test_parsers.py).
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlparse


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


# --- Wave B: recon tools ------------------------------------------------

def parse_masscan(data: str) -> list[dict]:
    """masscan -oJ output -> host dicts (open ports only, no service detail)."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    by_ip: dict[str, dict] = {}
    for rec in arr if isinstance(arr, list) else []:
        ip = rec.get("ip")
        if not ip:
            continue
        h = by_ip.setdefault(ip, {"address": ip, "hostnames": [], "services": []})
        for p in rec.get("ports", []):
            if p.get("status", "open") != "open":
                continue
            h["services"].append({"port": int(p["port"]), "proto": p.get("proto", "tcp"),
                                  "service": None, "product": None, "version": None})
    return list(by_ip.values())


def parse_httpx(data: str) -> list[dict]:
    """httpx -json output (JSONL) -> findings: live web endpoints + tech."""
    out = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        tech = o.get("tech") or o.get("technologies") or []
        detail = " · ".join(x for x in [f"[{o.get('status_code')}]", o.get("title"), o.get("webserver")] if x)
        out.append({"name": o.get("url") or o.get("input"), "severity": "info",
                    "host": o.get("host") or o.get("input"),
                    "matched_at": detail, "template": ", ".join(tech) if tech else (o.get("webserver") or "")})
    return out


_WW_META = {"HTTPServer", "Title", "IP", "Country", "PoweredBy", "X-Powered-By",
            "HTML5", "Script", "UncommonHeaders", "Email", "Cookies"}


def parse_whatweb(data: str) -> list[dict]:
    """whatweb --log-json output -> findings: detected technologies per target."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for rec in arr if isinstance(arr, list) else []:
        plugins = rec.get("plugins") or {}
        tech = [k for k in plugins if k not in _WW_META]

        def s(key):
            v = plugins.get(key) or {}
            strs = v.get("string") if isinstance(v, dict) else None
            return strs[0] if strs else None

        out.append({"name": rec.get("target"), "severity": "info", "host": s("IP"),
                    "matched_at": s("Title") or "", "template": s("HTTPServer") or ", ".join(tech)})
    return out


def parse_subfinder(data: str) -> list[dict]:
    """subfinder output (one subdomain per line) -> host dicts (no services yet)."""
    return [{"address": line.strip(), "hostnames": [], "services": []}
            for line in data.splitlines() if line.strip()]


def parse_dnsx(data: str) -> list[dict]:
    """dnsx -json output (JSONL) -> host dicts keyed by resolved IP, names attached."""
    by_ip: dict[str, dict] = {}
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = o.get("host")
        for ip in (o.get("a") or []):
            h = by_ip.setdefault(ip, {"address": ip, "hostnames": [], "services": []})
            if host and host not in h["hostnames"]:
                h["hostnames"].append(host)
    return list(by_ip.values())


def parse_gowitness(data: str) -> list[dict]:
    """gowitness JSON -> loot items (one screenshot each)."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for rec in arr if isinstance(arr, list) else []:
        url = rec.get("url") or rec.get("final_url") or ""
        host = urlparse(url).hostname if "://" in url else url
        out.append({"name": rec.get("filename") or url, "host": host,
                    "kind": "screenshot", "notes": rec.get("title")})
    return out


# --- Wave C: enumeration tools (all produce findings) -------------------

_NIKTO_INTERESTING = ("admin", "backup", "config", ".git", "traversal",
                      "injection", "default", "upload", "phpinfo", "shell")


def parse_nikto(data: str) -> list[dict]:
    """nikto -Format json output -> findings."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    host = o.get("host")
    out = []
    for v in o.get("vulnerabilities", []):
        msg = v.get("msg") or ""
        sev = "medium" if any(w in msg.lower() for w in _NIKTO_INTERESTING) else "info"
        out.append({"name": msg[:120], "severity": sev, "host": host,
                    "matched_at": v.get("url"), "template": v.get("id")})
    return out


def parse_enum4linux(data: str) -> list[dict]:
    """enum4linux-ng JSON -> SMB/AD findings (null session, shares, users)."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    host = o.get("target")
    out = []
    if (o.get("smb") or {}).get("null_session"):
        out.append({"name": "SMB null session allowed", "severity": "high", "host": host,
                    "matched_at": "anonymous SMB bind", "template": None})
    for name, info in (o.get("shares") or {}).items():
        access = (info or {}).get("access", "")
        if "NO ACCESS" in access.upper():
            continue
        out.append({"name": f"SMB share: {name} [{access}]",
                    "severity": "high" if "WRITE" in access.upper() else "medium",
                    "host": host, "matched_at": name, "template": None})
    users = o.get("users") or {}
    if users:
        names = [(u or {}).get("username") for u in users.values()]
        out.append({"name": f"{len(users)} domain users enumerated", "severity": "info", "host": host,
                    "matched_at": ", ".join(n for n in names if n)[:200], "template": None})
    return out


_TLS_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "WARN": "low"}


def parse_testssl(data: str) -> list[dict]:
    """testssl.sh JSON -> TLS findings (OK/INFO rows dropped)."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for r in arr if isinstance(arr, list) else []:
        sev = _TLS_SEV.get((r.get("severity") or "").upper())
        if not sev:
            continue
        out.append({"name": r.get("finding") or r.get("id"), "severity": sev,
                    "host": r.get("ip"), "matched_at": r.get("id"), "template": r.get("id")})
    return out


_SMB_SHARE = re.compile(r"^\s+(?P<share>\S+)\s+(?P<perm>READ, WRITE|READ ONLY|READ|WRITE|NO ACCESS)")


def parse_smbmap(data: str) -> list[dict]:
    """smbmap -H output -> share findings (readable/writable shares)."""
    out, host = [], None
    for line in data.splitlines():
        ip = re.search(r"IP:\s*(\S+?):", line)
        if ip:
            host = ip.group(1)
        m = _SMB_SHARE.match(line)
        if m and m.group("perm") != "NO ACCESS":
            perm = m.group("perm")
            out.append({"name": f"SMB share: {m.group('share')} [{perm}]",
                        "severity": "high" if "WRITE" in perm else "medium",
                        "host": host, "matched_at": m.group("share"), "template": None})
    return out


_SNMP = re.compile(r"^(?P<ip>\S+)\s+\[(?P<comm>[^\]]+)\]\s*(?P<rest>.*)$")


def parse_snmp(data: str) -> list[dict]:
    """onesixtyone / snmp sweep output -> findings (accepted community strings)."""
    out = []
    for line in data.splitlines():
        m = _SNMP.match(line.strip())
        if m:
            out.append({"name": f"SNMP community '{m.group('comm')}' accepted", "severity": "high",
                        "host": m.group("ip"), "matched_at": m.group("rest")[:160] or "SNMP responded",
                        "template": None})
    return out


# --- Wave D: web application tools --------------------------------------

def parse_feroxbuster(data: str) -> list[dict]:
    """feroxbuster --json output (JSONL) -> findings (discovered paths)."""
    out = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if o.get("type") not in (None, "response"):   # skip statistics lines
            continue
        url, status = o.get("url"), o.get("status")
        if not url:
            continue
        out.append({"name": url, "severity": "low" if status in (200, 204, 301, 302, 307, 401, 403) else "info",
                    "host": urlparse(url).hostname, "matched_at": url,
                    "template": f"{status} · {o.get('content_length')}b"})
    return out


def parse_wpscan(data: str) -> list[dict]:
    """wpscan --format json -> findings (core/plugin vulns, enumerated users)."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    host = o.get("target_url") or o.get("target_ip")
    out = []

    def cves(v):
        return ", ".join((v.get("references") or {}).get("cve", []))

    for v in (o.get("version") or {}).get("vulnerabilities", []):
        out.append({"name": f"WordPress core: {v.get('title')}", "severity": "high", "host": host,
                    "matched_at": cves(v) or "core", "template": None})
    for pname, pinfo in (o.get("plugins") or {}).items():
        for v in (pinfo or {}).get("vulnerabilities", []):
            out.append({"name": f"Plugin {pname}: {v.get('title')}", "severity": "high", "host": host,
                        "matched_at": cves(v) or pname, "template": None})
    users = o.get("users") or {}
    if users:
        out.append({"name": f"{len(users)} WordPress users enumerated", "severity": "info", "host": host,
                    "matched_at": ", ".join(users.keys())[:200], "template": None})
    return out


_SQLMAP_PARAM = re.compile(r"Parameter:\s*(?P<param>\S+)\s*\((?P<method>\w+)\)")
_SQLMAP_TYPE = re.compile(r"^\s*Type:\s*(?P<type>.+)$")


def parse_sqlmap(data: str) -> list[dict]:
    """sqlmap output -> findings (one per injectable parameter)."""
    out, cur = [], None
    for line in data.splitlines():
        m = _SQLMAP_PARAM.search(line)
        if m:
            cur = (m.group("param"), m.group("method"))
            continue
        t = _SQLMAP_TYPE.match(line)
        if t and cur:
            out.append({"name": f"SQL injection: parameter '{cur[0]}' ({cur[1]})", "severity": "high",
                        "host": None, "matched_at": t.group("type").strip(), "template": "SQLi"})
            cur = None   # first type per parameter is enough
    return out


def parse_dalfox(data: str) -> list[dict]:
    """dalfox jsonl output -> XSS findings."""
    out = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        sev = (o.get("severity") or "medium").lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        poc = o.get("poc") or o.get("data") or ""
        out.append({"name": f"XSS: {o.get('message_str') or o.get('inject_type') or 'reflected'}",
                    "severity": sev, "host": urlparse(poc).hostname,
                    "matched_at": poc, "template": o.get("cwe") or "XSS"})
    return out


_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


def parse_openapi(data: str) -> list[dict]:
    """OpenAPI 3.x / Swagger 2.0 JSON -> endpoint dicts (method, path, auth, params)."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    global_sec = bool(o.get("security"))
    out = []
    for path, item in (o.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            params = [p.get("name") for p in (op.get("parameters") or []) if p.get("name")]
            for ct in ((op.get("requestBody") or {}).get("content") or {}).values():   # OpenAPI 3 body
                params += list(((ct.get("schema") or {}).get("properties") or {}).keys())
            auth = ("security" in op and bool(op.get("security"))) or (global_sec and "security" not in op)
            out.append({"method": method.upper(), "path": path, "auth": auth,
                        "params": [p for p in params if p], "source": "openapi"})
    return out


def parse_arjun(data: str) -> list[dict]:
    """arjun JSON (url -> {params, method}) -> endpoint dicts with discovered params."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for url, info in (o.items() if isinstance(o, dict) else []):
        if not isinstance(info, dict):
            continue
        out.append({"method": (info.get("method") or "GET").upper(), "path": url, "auth": False,
                    "params": info.get("params") or [], "source": "arjun"})
    return out


def _score(value) -> float | None:
    """A CVSS score as a number, or None. The column would keep text or infinity as it is, and then the
    page shows markup, and the workspace and the report fail to open."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


def parse_nessus(data: str) -> list[dict]:
    """Nessus .nessus XML -> vulnerability dicts (one per CVE; info items dropped).

    # ponytail: stdlib ElementTree for operator-supplied scan files; switch to
    #           defusedxml if ingesting untrusted XML.
    """
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return []
    out = []
    for rh in root.iter("ReportHost"):
        host = rh.get("name")
        for item in rh.findall("ReportItem"):
            if (item.get("severity") or "0") == "0":        # skip informational
                continue
            cvss = _score(item.findtext("cvss3_base_score")) or _score(item.findtext("cvss_base_score"))
            port, svc = item.get("port"), item.get("svc_name")
            service = f"{port}/{svc}" if port and port != "0" else svc
            cves = [c.text for c in item.findall("cve") if c.text] or [f"NESSUS-{item.get('pluginID')}"]
            for cve in cves:
                out.append({"cve": cve, "cvss": cvss, "title": item.get("pluginName"),
                            "host": host, "service": service})
    return out


_ZAP_SEV = {"high": "high", "medium": "medium", "low": "low", "informational": "info", "info": "info"}


def parse_zap(data: str) -> list[dict]:
    """OWASP ZAP (or Burp) JSON report -> findings."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for site in (o.get("site") or []):
        host = site.get("@name") or site.get("name")
        for a in (site.get("alerts") or []):
            risk = (a.get("riskdesc") or "info").split()[0].lower()
            inst = a.get("instances") or []
            out.append({"name": a.get("name") or a.get("alert"), "severity": _ZAP_SEV.get(risk, "info"),
                        "host": host, "matched_at": (inst[0].get("uri") if inst else None), "template": "ZAP"})
    return out


# --- Wave F: credential / AD-depth tools --------------------------------
# IMPORTANT: none of these capture a password or hash. They record identities
# only — which account was found/validated/captured — never the secret itself.

_KERB_LOGIN = re.compile(r"VALID LOGIN:\s*(?:(?P<domain>[^\\/]+)[\\/])?(?P<user>[^:\s]+):")


def parse_kerbrute(data: str) -> list[dict]:
    """kerbrute output -> credentials for VALID LOGIN lines (password NOT stored)."""
    out = []
    for line in data.splitlines():
        m = _KERB_LOGIN.search(line)
        if m:
            out.append({"protocol": "kerberos", "host": m.group("domain") or "",
                        "domain": m.group("domain"), "user": m.group("user").strip(),
                        "admin": False, "valid": True})
    return out


_SPN_HASH = re.compile(r"\$krb5tgs\$\d+\$\*(?P<user>[^$*]+)\$(?P<domain>[^$]+)\$")


def parse_getuserspns(data: str) -> list[dict]:
    """impacket GetUserSPNs output -> Kerberoastable findings (TGS hash NOT stored)."""
    out, seen = [], set()
    for line in data.splitlines():
        m = _SPN_HASH.search(line)
        if m and m.group("user") not in seen:
            seen.add(m.group("user"))
            out.append({"name": f"Kerberoastable: {m.group('user')}@{m.group('domain')}", "severity": "high",
                        "host": None, "matched_at": "TGS ticket captured — crack offline", "template": "T1558.003"})
    return out


_ASREP_HASH = re.compile(r"\$krb5asrep\$\d+\$(?P<user>[^@]+)@(?P<domain>[^:]+):")


def parse_getnpusers(data: str) -> list[dict]:
    """impacket GetNPUsers output -> AS-REP roastable findings (hash NOT stored)."""
    out, seen = [], set()
    for line in data.splitlines():
        m = _ASREP_HASH.search(line)
        if m and m.group("user") not in seen:
            seen.add(m.group("user"))
            out.append({"name": f"AS-REP roastable: {m.group('user')}@{m.group('domain')}", "severity": "high",
                        "host": None, "matched_at": "no Kerberos pre-auth — crack offline", "template": "T1558.004"})
    return out


# domain\user:rid:lmhash:nthash:::  — the two 32-hex hashes are matched but NEVER captured
_SECRETSDUMP = re.compile(r"^(?:(?P<domain>[^\\/:]+)[\\/])?(?P<user>[^:]+):(?P<rid>\d+):[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::")


def parse_secretsdump(data: str) -> list[dict]:
    """impacket secretsdump output -> credentials (identity only; hashes discarded)."""
    out = []
    for line in data.splitlines():
        m = _SECRETSDUMP.match(line.strip())
        if m:
            user = m.group("user")
            out.append({"protocol": "ntlm", "host": m.group("domain") or "", "domain": m.group("domain"),
                        "user": user, "admin": m.group("rid") == "500" or user.lower() == "administrator",
                        "valid": True})
    return out


_RESP_USER = re.compile(r"NTLMv2-SSP Username\s*:\s*(?:(?P<domain>[^\\/]+)[\\/])?(?P<user>\S+)", re.I)


def parse_responder(data: str) -> list[dict]:
    """Responder log -> credentials for captured NetNTLM identities (hash NOT stored)."""
    out, seen = [], set()
    for line in data.splitlines():
        m = _RESP_USER.search(line)
        if m and (m.group("domain"), m.group("user")) not in seen:
            seen.add((m.group("domain"), m.group("user")))
            out.append({"protocol": "netntlm", "host": m.group("domain") or "", "domain": m.group("domain"),
                        "user": m.group("user"), "admin": False, "valid": True})
    return out


def parse_ldapdomaindump(data: str) -> list[dict]:
    """ldapdomaindump JSON -> findings (enum summary + risky account flags)."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    users, groups, comps = o.get("users") or [], o.get("groups") or [], o.get("computers") or []
    domain = o.get("domain")
    out = [{"name": f"LDAP enum: {len(users)} users, {len(groups)} groups, {len(comps)} computers",
            "severity": "info", "host": domain, "matched_at": domain, "template": "T1087.002"}]
    for u in users:
        name = u.get("sAMAccountName") or u.get("name")
        uac = u.get("userAccountControl") or 0
        if u.get("adminCount") in (1, True):
            out.append({"name": f"Privileged account (adminCount): {name}", "severity": "medium",
                        "host": domain, "matched_at": "adminCount=1", "template": None})
        if uac & 0x0020:       # PASSWD_NOTREQD
            out.append({"name": f"PASSWD_NOTREQD: {name}", "severity": "high", "host": domain,
                        "matched_at": "password not required", "template": None})
        if uac & 0x10000:      # DONT_EXPIRE_PASSWORD
            out.append({"name": f"Password never expires: {name}", "severity": "low", "host": domain,
                        "matched_at": "DONT_EXPIRE_PASSWORD", "template": None})
    return out


def parse_pingcastle(data: str) -> list[dict]:
    """PingCastle XML -> findings (one per risk rule; severity from points)."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return []
    out = []
    for r in root.iter("HealthcheckRiskRule"):
        try:
            pts = int(r.findtext("Points") or 0)
        except ValueError:
            pts = 0
        sev = "high" if pts >= 30 else "medium" if pts >= 15 else "low"
        out.append({"name": f"PingCastle: {r.findtext('RiskId') or r.findtext('Category')}",
                    "severity": sev, "host": None,
                    "matched_at": (r.findtext("Rationale") or "")[:200], "template": r.findtext("Category")})
    return out


def parse_hashcat_potfile(data: str) -> list[dict]:
    """hashcat potfile -> a single count finding. Plaintext and hashes are NOT stored."""
    n = sum(1 for line in data.splitlines() if ":" in line and line.strip())
    if not n:
        return []
    return [{"name": f"{n} password hash(es) cracked offline", "severity": "high", "host": None,
             "matched_at": "hashcat potfile (plaintext not stored)", "template": "T1110.002"}]


# --- Wave G: cloud & container ------------------------------------------

_CLOUD_LEVEL = {"danger": "high", "warning": "medium", "info": "info"}


def parse_scoutsuite(data: str) -> list[dict]:
    """ScoutSuite results -> cloud posture findings (only rules with flagged resources)."""
    s = data.strip()
    if s.startswith("scoutsuite_results"):              # real output wraps JSON as JS
        s = s.split("=", 1)[1].strip().rstrip(";")
    try:
        o = json.loads(s)
    except json.JSONDecodeError:
        return []
    provider = o.get("provider_code") or o.get("provider") or "cloud"
    out = []
    for svc, sdata in (o.get("services") or {}).items():
        for rid, r in (sdata.get("findings") or {}).items():
            n = r.get("flagged_items") if r.get("flagged_items") is not None else len(r.get("items") or [])
            if not n:
                continue
            out.append({"name": f"{provider}/{svc}: {r.get('description') or rid}",
                        "severity": _CLOUD_LEVEL.get((r.get("level") or "info").lower(), "info"),
                        "host": provider, "matched_at": f"{n} resource(s)", "template": rid})
    return out


def parse_prowler(data: str) -> list[dict]:
    """Prowler JSON -> findings for FAIL checks."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for c in (arr if isinstance(arr, list) else []):
        if (c.get("Status") or c.get("status_code") or "").upper() not in ("FAIL", "FAILED"):
            continue
        sev = (c.get("Severity") or c.get("severity") or "medium").lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        out.append({"name": f"Prowler: {c.get('CheckTitle') or c.get('check_title')}", "severity": sev,
                    "host": c.get("ServiceName") or c.get("service_name"),
                    "matched_at": c.get("ResourceId") or c.get("resource_id"),
                    "template": c.get("CheckID") or c.get("check_id")})
    return out


# --- Wave I: post-exploitation (document-only; operator's own tool output) ----

_CVE_RE = re.compile(r"CVE-\d{4}-\d+")


def parse_linpeas(data: str) -> list[dict]:
    """linpeas/winpeas output -> local privilege-escalation lead findings.

    Keeps lines flagged '[+]'; severity from linpeas' own confidence wording.
    """
    out = []
    for line in data.splitlines():
        line = line.strip()
        if not line.startswith("[+]"):
            continue
        text = line[3:].strip()
        low = text.lower()
        sev = ("high" if ("99%" in low or "probable" in low or "pwnkit" in low) else
               "medium" if "possible" in low else "info")
        cve = _CVE_RE.search(text)
        out.append({"name": f"linpeas: {text}", "severity": sev, "host": None,
                    "matched_at": "local privilege-escalation lead", "template": cve.group(0) if cve else None})
    return out


def parse_msf_loot(data: str) -> list[dict]:
    """Metasploit loot JSON -> loot items (reference only; no secret content stored)."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for item in (arr if isinstance(arr, list) else []):
        out.append({"name": item.get("info") or item.get("type") or item.get("path"),
                    "host": item.get("host"), "kind": item.get("type") or "loot", "notes": item.get("path")})
    return out


def parse_sliver_sessions(data: str) -> list[dict]:
    """C2 (Sliver) session export -> findings documenting active footholds."""
    try:
        arr = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for s in (arr if isinstance(arr, list) else []):
        host = s.get("Hostname") or s.get("RemoteAddress")
        out.append({"name": f"Active C2 session: {s.get('Username')}@{host}", "severity": "info",
                    "host": host, "matched_at": f"{s.get('OS', '')} · {s.get('RemoteAddress', '')}".strip(" ·"),
                    "template": "session"})
    return out


_TRIVY_CVSS = {"CRITICAL": 9.8, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 3.0}


def parse_trivy(data: str) -> list[dict]:
    """Trivy JSON -> vulnerability dicts (image/IaC scan)."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    out = []
    for res in (o.get("Results") or []):
        target = res.get("Target")
        for v in (res.get("Vulnerabilities") or []):
            cve = v.get("VulnerabilityID")
            if not cve:
                continue
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = _score((src or {}).get("V3Score")) or _score((src or {}).get("V2Score"))
                if cvss:
                    break
            if cvss is None:
                cvss = _TRIVY_CVSS.get((v.get("Severity") or "").upper())
            out.append({"cve": cve, "cvss": cvss, "title": v.get("Title") or v.get("PkgName"),
                        "host": target, "service": f"{v.get('PkgName')} {v.get('InstalledVersion', '')}".strip()})
    return out


def parse_grype(data: str) -> list[dict]:
    """grype JSON (image / directory / SBOM scan) -> vulnerability dicts."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    t = (o.get("source") or {}).get("target")
    target = t.get("userInput") if isinstance(t, dict) else t   # image -> object, dir -> string
    out = []
    for m in (o.get("matches") or []):
        v = m.get("vulnerability") or {}
        cve = v.get("id")
        if not cve:
            continue
        cvss = None
        for c in (v.get("cvss") or []):
            cvss = _score(((c or {}).get("metrics") or {}).get("baseScore"))
            if cvss:
                break
        if cvss is None:
            cvss = _TRIVY_CVSS.get((v.get("severity") or "").upper())   # same severity->score fallback
        art = m.get("artifact") or {}
        out.append({"cve": cve, "cvss": cvss, "title": (v.get("description") or art.get("name") or "")[:140],
                    "host": target, "service": f"{art.get('name') or ''} {art.get('version') or ''}".strip()})
    return out


# --- SSH configuration review (ssh-audit -j) ------------------------------

_SSH_NOTE_SEV = {"fail": "medium", "warn": "low"}


def parse_ssh_audit(data: str) -> list[dict]:
    """ssh-audit JSON -> SSH config findings: weak/broken algorithms + known CVEs for the banner."""
    try:
        o = json.loads(data)
    except json.JSONDecodeError:
        return []
    host = str(o.get("target") or "").rsplit(":", 1)[0] or None   # "10.10.10.5:22" -> "10.10.10.5"
    banner = (o.get("banner") or {}).get("software") or ""
    out = []
    for kind in ("kex", "key", "enc", "mac"):
        for a in (o.get(kind) or []):
            notes = a.get("notes") or {}
            for level in ("fail", "warn"):
                for msg in (notes.get(level) or []):
                    out.append({"name": f"ssh {kind}: {a.get('algorithm')} — {msg}",
                                "severity": _SSH_NOTE_SEV[level], "host": host,
                                "matched_at": banner, "template": a.get("algorithm")})
    for c in (o.get("cves") or []):
        score = c.get("cvssv2") or 0
        sev = "high" if score >= 7 else "medium" if score >= 4 else "low"
        out.append({"name": f"{c.get('name')}: {c.get('description') or ''}".rstrip(": "),
                    "severity": sev, "host": host, "matched_at": banner, "template": c.get("name")})
    return out
