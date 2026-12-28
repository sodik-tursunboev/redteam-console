"""Pure parsers: a tool's raw output -> plain dicts for the workspace store.

No network, no DB, no filesystem here. That keeps them trivially testable
against the saved fixtures in samples/ (see tests/test_parsers.py).
"""
from __future__ import annotations

import codecs
import functools
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlparse


class BadOutput(ValueError):
    """This is not what the tool prints when it worked. It must never look like "nothing found"."""


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")   # colours
# control characters, half characters that SQLite refuses, and marks that reverse the text after them
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")
_MAX_FIELD = 4000                               # characters; a target decides how long its banner is
_NESTED = {"hostnames", "services", "params", "props", "nodes", "edges", "findings"}
_NUMBERS = {"port", "cvss"}
_SHAPE_ERRORS = (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, ET.ParseError)


def _decode(data: str | bytes) -> str:
    """Tool output as text without colours or a byte order mark. PowerShell's ">" writes UTF-16."""
    if isinstance(data, bytes):
        utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        data = data.decode("utf-16" if utf16 else "utf-8", "replace")
    return _ANSI.sub("", data.removeprefix("\ufeff"))


def _lines(text: str) -> list[str]:
    """Lines as the tool printed them. splitlines() also breaks at characters such as U+0085, so a
    target could cut its own result in two or start a line of its own."""
    return [line.removesuffix("\r") for line in text.split("\n")]


def _clean(value):
    """Parsed values that are safe to store: plain text, short enough, of the type the columns expect."""
    if isinstance(value, str):
        value = _UNSAFE.sub("\ufffd", value)
        return value if len(value) <= _MAX_FIELD else value[:_MAX_FIELD] + " … (cut)"
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for k, v in value.items():
        if isinstance(v, (dict, list)) and k not in _NESTED:
            raise BadOutput(f"unexpected kind of value for {k}")
        if isinstance(v, (int, float)) and not isinstance(v, bool) and k not in _NUMBERS:
            v = str(v)
        out[k] = _clean(v)
    if "severity" in out and out["severity"] not in _SEV_ORDER:
        out["severity"] = "unknown"
    return out


def _parser(tool: str, may_be_empty: bool = False):
    """Every parser goes through this: decoded text in, safe values out, and BadOutput for text that
    is not this tool's output. may_be_empty: the tool prints nothing when it finds nothing."""
    def wrap(fn):
        @functools.wraps(fn)
        def run(data: str | bytes):
            text = _decode(data)
            try:
                if not text.strip():
                    if may_be_empty:
                        return []
                    raise BadOutput("the tool printed nothing")
                return _clean(fn(text))
            except BadOutput:
                raise
            except _SHAPE_ERRORS as exc:
                raise BadOutput(f"not readable as {tool} output ({type(exc).__name__})") from exc
        return run
    return wrap


def _has(o, keys) -> dict:
    """The JSON object, if it has at least one of these keys. Another tool's file has not."""
    if not isinstance(o, dict) or not any(k in o for k in keys):
        raise BadOutput("this is JSON of another kind")
    return o


def _object(text: str, *keys: str) -> dict:
    return _has(json.loads(text), keys)


def _array(text: str, *keys: str) -> list[dict]:
    a = json.loads(text)
    if not isinstance(a, list) or not all(isinstance(r, dict) for r in a):
        raise BadOutput("this is JSON of another kind")
    if a:
        _has(a[0], keys)
    return a


def _each_line(text: str, keys: tuple, build) -> tuple[list[dict], int]:
    """JSON Lines -> (records, number of lines that could not be read). build() returns None to skip one."""
    out, read, bad = [], 0, 0
    for line in _lines(text):
        if not line.strip():
            continue
        try:
            rec = _clean(build(_has(json.loads(line), keys)))
            read += 1
        except _SHAPE_ERRORS:
            bad += 1
            continue
        if rec:
            out.append(rec)
    if bad and not read:
        raise BadOutput("no line of it can be read")
    return out, bad


def _json_findings(tool: str, text: str, keys: tuple, build) -> list[dict]:
    """JSON Lines -> findings. Unreadable lines become a finding too, so that nothing is lost quietly."""
    out, bad = _each_line(text, keys, build)
    if bad:
        out.append({"name": f"{bad} line(s) of {tool} output could not be read", "severity": "info",
                    "host": None, "matched_at": "these results are incomplete", "template": None})
    return out


def _host_of(url) -> str | None:
    """The host in a URL, or None. urlparse raises on a broken IPv6 address."""
    try:
        return urlparse(url).hostname
    except ValueError:
        return None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _port(value) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise BadOutput("impossible port number")
    return port


def _xml(text: str, root_tag: str) -> ET.Element:
    """Parse XML with this root. No tool here defines entities, so a file that does is refused: they
    can expand to gigabytes. ElementTree does not load external ones."""
    if "<!ENTITY" in text:
        raise BadOutput("the XML defines entities")
    root = ET.fromstring(text)
    if root.tag != root_tag:
        raise BadOutput(f"this is XML of another kind: <{str(root.tag)[:40]}>")
    return root


@_parser("nmap")
def parse_nmap_xml(data: str) -> list[dict]:
    """nmap -oX output -> [{address, hostnames, services:[{port,proto,service,product,version}]}].

    Skips hosts that are down and ports that aren't open.
    """
    root = _xml(data, "nmaprun")
    end = root.find("runstats/finished")
    if end is not None and end.get("exit") == "error":
        raise BadOutput("the scan ended with an error")
    total = root.find("runstats/hosts")
    if total is not None and total.get("total") == "0":   # e.g. the name did not resolve
        raise BadOutput("it scanned no host")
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
                "port": _port(p.get("portid")),
                "proto": p.get("protocol") or "tcp",
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
            })

        hosts.append({"address": address, "hostnames": hostnames, "services": services})

    return hosts


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


@_parser("nuclei", may_be_empty=True)
def parse_nuclei_jsonl(data: str) -> list[dict]:
    """nuclei -jsonl output (one JSON object per line) -> finding dicts.

    Tolerant: a malformed line is counted, not fatal. Sorted most severe first.
    """
    def build(o):
        info = o.get("info") or {}
        return {
            "template": o.get("template-id") or o.get("templateID"),
            "name": info.get("name"),
            "severity": (info.get("severity") or "unknown").lower(),
            "host": o.get("host"),
            "matched_at": o.get("matched-at") or o.get("matched_at"),
        }

    out = _json_findings("nuclei", data, ("template-id", "templateID"), build)
    out.sort(key=lambda f: _SEV_ORDER.get(f["severity"], 9))
    return out


@_parser("ffuf")
def parse_ffuf_json(data: str) -> list[dict]:
    """ffuf -of json output -> finding dicts (one per discovered path).

    Content discovery isn't a vuln by itself, so everything is low/info: a
    reachable 2xx/3xx is marked 'low' (worth a look), the rest 'info'.
    """
    out: list[dict] = []
    for r in _object(data, "results")["results"] or []:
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
# (ssh and ftp have no domain; with a domain the name may hold spaces)
_NXC_LINE = re.compile(r"(?P<proto>\S+)\s+(?P<host>\S+)\s+\d+\s")
_NXC_MARK = re.compile(r"\[[-+*!]\]")
_NXC_CRED = re.compile(r"\s+(?:(?P<domain>[^\\/\s:]+)[\\/](?P<user>[^\\/:]+)|(?P<local>[^\\/\s:]+)):")


@_parser("NetExec", may_be_empty=True)
def parse_netexec(data: str) -> list[dict]:
    """NetExec/CrackMapExec output -> VALIDATED credential dicts.

    Only lines marking a successful auth ("[+]") are kept. The password is
    deliberately NOT captured — we record which user works on which host, never
    the secret itself. Admin access is flagged from the "(Pwn3d!)" marker.
    "(Guest)" is not a valid login: that server lets any name and password in.
    """
    out: list[dict] = []
    for line in _lines(data):
        head, marks = _NXC_LINE.match(line), list(_NXC_MARK.finditer(line))
        # NetExec writes one marker per line. A second one was put there by the server, in its name or
        # its version, to look like a login.
        if not head or len(marks) != 1 or marks[0][0] != "[+]":
            continue
        m = _NXC_CRED.match(line, marks[0].end())
        if not m or " (Guest)" in line:
            continue
        out.append({
            "protocol": head["proto"].lower(),
            "host": head["host"],
            "domain": m["domain"],
            "user": m["user"] or m["local"],
            "admin": " (Pwn3d!)" in line,
            "valid": True,
        })
    return out


_HV_NAMES = {"DOMAIN ADMINS", "ENTERPRISE ADMINS", "DOMAIN CONTROLLERS", "ADMINISTRATORS", "SCHEMA ADMINS"}
# the same groups by number, which no translation or rename changes
_HV_SID = re.compile(r"S-1-5-21-\d+-\d+-\d+-(512|516|518|519)|(.+-)?S-1-5-32-544")
_REAL_SID = re.compile(r"(.+-)?S-1-5-(21-\d+-\d+-\d+-\d+|32-\d+)")
_SH_TYPES = {"users": "User", "groups": "Group", "computers": "Computer",
             "domains": "Domain", "ous": "OU", "gpos": "GPO", "containers": "Container"}


def _high_value(ntype: str, name: str, sid: str | None) -> bool:
    """The domain itself and the groups that own it. By name only without a real SID, and only the exact
    name: FORMER DOMAIN ADMINS and DHCP ADMINISTRATORS are not targets."""
    if ntype == "Domain" or (sid and _HV_SID.fullmatch(sid)):
        return True
    return not (sid and _REAL_SID.fullmatch(sid)) and name.upper().split("@")[0] in _HV_NAMES


@_parser("SharpHound")
def parse_sharphound(data: str) -> dict:
    """SharpHound/BloodHound JSON -> {"nodes": [...], "edges": [...]}.

    Accepts either a combined object with users/groups/computers keys, or a
    single collector file of the {"data": [...], "meta": {"type": ...}} shape.
    Edges are resolved from SIDs to names: MemberOf (group members), ACL rights
    (Aces: GenericAll/WriteDacl/Owns/...), and AdminTo (computer LocalAdmins).
    SharpHound writes one file per type, so the other end is often in another file: that end stays
    a SID, and adgraph.ingest names it when the file with it is imported.
    # ponytail: a documented subset of the schema — enough for attack-path
    #           reasoning; add edge kinds as needed for a specific collector.
    """
    o = _object(data, "data", *_SH_TYPES)
    buckets = []  # (ntype, [objects])
    if "data" in o and "meta" in o:
        t = (o.get("meta") or {}).get("type", "")
        buckets.append((_SH_TYPES.get(t, (t or "node").capitalize()), o.get("data") or []))
    else:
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
                "high_value": bool(props.get("highvalue")) or _high_value(ntype, name, sid),
                "props": {"enabled": props.get("enabled"),
                          "spn": bool(props.get("hasspn") or props.get("serviceprincipalnames"))},
            })
            objs.append((ntype, obj, name))

    edges: list[dict] = []

    def link(src: str | None, dst: str | None, etype: str | None) -> None:
        src, dst = sid2name.get(src, src), sid2name.get(dst, dst)
        if src and dst and etype and src != dst:
            edges.append({"src": src, "dst": dst, "etype": etype})

    for ntype, obj, name in objs:
        for m in (obj.get("Members") or []):
            link(m.get("ObjectIdentifier"), name, "MemberOf")
        for ace in (obj.get("Aces") or []):
            link(ace.get("PrincipalSID"), name, ace.get("RightName"))
        la = obj.get("LocalAdmins")
        results = list((la.get("Results") if isinstance(la, dict) else la) or [])
        for group in (obj.get("LocalGroups") or []):   # collectors since 2023 list all local groups
            if (group.get("ObjectIdentifier") or "").endswith("-544"):   # Administrators
                results += group.get("Results") or []
        for a in results:
            link(a.get("ObjectIdentifier"), name, "AdminTo")
        # Sessions: a user logged into this computer. Own the box -> reach the user.
        sess = obj.get("Sessions")
        sresults = sess.get("Results") if isinstance(sess, dict) else sess
        for s in (sresults or []):
            link(name, s.get("UserSID") or s.get("ObjectIdentifier"), "HasSession")
        # AllowedToAct = resource-based constrained delegation: principal can take over this computer.
        ata = obj.get("AllowedToAct")
        aresults = ata.get("Results") if isinstance(ata, dict) else ata
        for a in (aresults or []):
            link(a.get("ObjectIdentifier"), name, "AllowedToAct")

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


@_parser("certipy")
def parse_certipy(data: str) -> dict:
    """certipy 'find' JSON -> {"edges": [...], "findings": [...]} for ADCS ESC abuse.

    Each vulnerable template yields a critical finding and, per enrollee, an attack
    edge enrollee -ADCS-ESCx-> Domain Admins (ESC1/4/etc. let the enrollee obtain a
    certificate as any principal).
    # ponytail: ESC -> Domain Admins is a modeling shortcut; a full model would
    #           route via the CA and the specific template. Enough for path reasoning.

    certipy writes {"0": {...}, "1": {...}} for a list, a text for an empty one, and "[!] " in
    front of Vulnerabilities.
    """
    o = _object(data, "Certificate Templates", "certificate_templates")

    def rows(value) -> list[dict]:
        return list(value.values()) if isinstance(value, dict) else value if isinstance(value, list) else []

    def vulns(row: dict) -> dict:
        return row.get("[!] Vulnerabilities") or row.get("Vulnerabilities") or {}

    edges, findings = [], []
    domain_of_ca = None
    for ca in rows(o.get("Certificate Authorities")):
        dns = ca.get("DNS Name") or ""
        domain_of_ca = domain_of_ca or dns.partition(".")[2].upper() or None
        for esc, desc in vulns(ca).items():
            findings.append({"name": f"ADCS {esc}: certificate authority {ca.get('CA Name') or '?'}",
                             "severity": "critical", "host": dns or None,
                             "matched_at": desc if isinstance(desc, str) else esc, "template": esc})
    for tmpl in rows(o.get("Certificate Templates") or o.get("certificate_templates")):
        tname = tmpl.get("Template Name") or tmpl.get("name") or "?"
        perms = tmpl.get("Permissions") or {}
        enroll = tmpl.get("Enrollment Rights") or (perms.get("Enrollment Permissions") or {}).get("Enrollment Rights") or []
        control = perms.get("Object Control Permissions") or {}
        writers = [p for k, v in control.items() if isinstance(v, list) and ("Write" in k or "Full" in k) for p in v]
        for esc, desc in vulns(tmpl).items():
            # ESC4 is the right to change the template. Being able to enroll does not help there.
            rights = (writers or enroll) if esc == "ESC4" else enroll
            findings.append({
                "name": f"ADCS {esc}: template {tname}",
                "severity": "critical", "host": None,
                "matched_at": desc if isinstance(desc, str) else esc,
                "template": esc,
            })
            for src in dict.fromkeys(_principal_to_name(r) for r in rights):
                domain = src.split("@")[-1] if "@" in src else domain_of_ca
                # admins may enroll everywhere, that is no attack. Without a domain there is no target to name.
                if domain and src.split("@")[0] not in _HV_NAMES:
                    edges.append({"src": src, "dst": f"DOMAIN ADMINS@{domain}", "etype": f"ADCS-{esc}"})
    return {"edges": edges, "findings": findings}


# --- Wave B: recon tools ------------------------------------------------

@_parser("masscan", may_be_empty=True)
def parse_masscan(data: str) -> list[dict]:
    """masscan -oJ output -> host dicts (open ports only, no service detail)."""
    by_ip: dict[str, dict] = {}
    for rec in _array(data, "ip"):
        ip = rec.get("ip")
        if not ip:
            continue
        h = by_ip.setdefault(ip, {"address": ip, "hostnames": [], "services": []})
        for p in rec.get("ports", []):
            if p.get("status", "open") != "open":
                continue
            s = {"port": _port(p["port"]), "proto": p.get("proto", "tcp"),
                 "service": None, "product": None, "version": None}
            if s not in h["services"]:   # it writes a second record for the banner of the same port
                h["services"].append(s)
    return list(by_ip.values())


@_parser("httpx", may_be_empty=True)
def parse_httpx(data: str) -> list[dict]:
    """httpx -json output (JSONL) -> findings: live web endpoints + tech."""
    def build(o):
        tech = o.get("tech") or o.get("technologies") or []
        detail = " · ".join(x for x in [f"[{o.get('status_code')}]", o.get("title"), o.get("webserver")] if x)
        return {"name": o.get("url") or o.get("input"), "severity": "info",
                "host": o.get("host") or o.get("input"),
                "matched_at": detail, "template": ", ".join(tech) if tech else (o.get("webserver") or "")}

    return _json_findings("httpx", data, ("url", "input"), build)


_WW_META = {"HTTPServer", "Title", "IP", "Country", "PoweredBy", "X-Powered-By",
            "HTML5", "Script", "UncommonHeaders", "Email", "Cookies"}


@_parser("whatweb")
def parse_whatweb(data: str) -> list[dict]:
    """whatweb --log-json output -> findings: detected technologies per target."""
    out = []
    for rec in _array(data, "target"):
        if not rec:   # some versions end the list with an empty object
            continue
        plugins = rec.get("plugins") or {}
        tech = [k for k in plugins if k not in _WW_META]

        def s(key):
            v = plugins.get(key) or {}
            strs = v.get("string") if isinstance(v, dict) else None
            return strs[0] if strs else None

        out.append({"name": rec.get("target"), "severity": "info", "host": s("IP"),
                    "matched_at": s("Title") or "", "template": s("HTTPServer") or ", ".join(tech)})
    return out


_DNS_NAME = re.compile(r"\s*((?:\*\.)?[\w-]+(?:\.[\w-]+)+)\.?\s*$")


@_parser("subfinder", may_be_empty=True)
def parse_subfinder(data: str) -> list[dict]:
    """subfinder output (one subdomain per line) -> host dicts (no services yet)."""
    names = [m[1] for m in map(_DNS_NAME.match, _lines(data)) if m]
    if not names:
        raise BadOutput("no line of it is a host name")
    return [{"address": n, "hostnames": [], "services": []} for n in dict.fromkeys(names)]


@_parser("dnsx", may_be_empty=True)
def parse_dnsx(data: str) -> list[dict]:
    """dnsx -json output (JSONL) -> host dicts keyed by resolved IP, names attached."""
    by_ip: dict[str, dict] = {}

    def build(o):
        host = o.get("host")
        for ip in (o.get("a") or []):
            h = by_ip.setdefault(ip, {"address": ip, "hostnames": [], "services": []})
            if host and host not in h["hostnames"]:
                h["hostnames"].append(host)

    _, bad = _each_line(data, ("host",), build)
    if bad:
        raise BadOutput(f"{bad} line(s) of it cannot be read")
    return list(by_ip.values())


@_parser("gowitness")
def parse_gowitness(data: str) -> list[dict]:
    """gowitness JSON -> loot items (one screenshot each)."""
    def build(rec):
        if rec.get("failed"):   # no picture was taken
            return None
        url = rec.get("url") or rec.get("final_url") or ""
        host = _host_of(url) if "://" in url else url
        return {"name": rec.get("file_name") or rec.get("filename") or url, "host": host,
                "kind": "screenshot", "notes": rec.get("title")}

    if data.lstrip().startswith("["):
        out = [x for x in map(build, _array(data, "url")) if x]
        if out or not json.loads(data):
            return out
    else:
        out, bad = _each_line(data, ("url",), build)
        if bad:
            raise BadOutput(f"{bad} line(s) of it cannot be read")
        if out:
            return out
    raise BadOutput("no screenshot was taken")


# --- Wave C: enumeration tools (all produce findings) -------------------

_NIKTO_INTERESTING = ("admin", "backup", "config", ".git", "traversal",
                      "injection", "default", "upload", "phpinfo", "shell")


@_parser("nikto")
def parse_nikto(data: str) -> list[dict]:
    """nikto -Format json output -> findings. Since 2.5 it is a list with one object per host."""
    hosts = _array(data, "vulnerabilities") if data.lstrip().startswith("[") else [_object(data, "vulnerabilities")]
    out = []
    for o in hosts:
        for v in o.get("vulnerabilities") or []:
            msg = v.get("msg") or ""
            sev = "medium" if any(w in msg.lower() for w in _NIKTO_INTERESTING) else "info"
            out.append({"name": msg[:120], "severity": sev, "host": o.get("host"),
                        "matched_at": v.get("url"), "template": v.get("id")})
    return out


@_parser("enum4linux-ng")
def parse_enum4linux(data: str) -> list[dict]:
    """enum4linux-ng JSON -> SMB/AD findings (null session, shares, users)."""
    o = _object(data, "target")
    host = o["target"].get("host") if isinstance(o["target"], dict) else o["target"]
    out = []
    # the key moved between versions of the tool
    if ((o.get("smb") or {}).get("null_session") or o.get("null_session_possible")
            or (o.get("sessions") or {}).get("null")):
        out.append({"name": "SMB null session allowed", "severity": "high", "host": host,
                    "matched_at": "anonymous SMB bind", "template": None})
    for name, info in (o.get("shares") or {}).items():
        access = (info or {}).get("access") or "NO ACCESS"
        if isinstance(access, dict):   # {"mapping": "ok", "listing": "ok"}: it checks reading only
            access = "READ" if access.get("listing") == "ok" else "NO ACCESS"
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


_TLS_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "WARN": "low"}


@_parser("testssl")
def parse_testssl(data: str) -> list[dict]:
    """testssl.sh JSON -> TLS findings (OK/INFO rows dropped).

    --jsonfile is a flat list with "ip": "name/address". --jsonfile-pretty has one object per
    server in scanResult, and in it a list per section."""
    if data.lstrip().startswith("["):
        rows = [((r.get("ip") or "").split("/")[0], r) for r in _array(data, "id")]
    else:
        rows = [(server.get("targetHost") or server.get("ip"), r)
                for server in _object(data, "scanResult")["scanResult"] or []
                for section in [[server], *server.values()] if isinstance(section, list)
                for r in section if isinstance(r, dict) and "severity" in r]
    out = []
    for host, r in rows:
        level = (r.get("severity") or "").upper()
        if level == "FATAL":
            raise BadOutput(f"it gave up: {str(r.get('finding'))[:200]}")
        sev = _TLS_SEV.get(level)
        if not sev:
            continue
        out.append({"name": r.get("finding") or r.get("id"), "severity": sev,
                    "host": host or None, "matched_at": r.get("id"), "template": r.get("id")})
    if not rows:
        raise BadOutput("nothing was tested")
    return out


_SMB_HOST = re.compile(r"\[\+\]\s*IP:\s*(\S+):\d+\b")
_SMB_PERMS = {"READ, WRITE", "READ ONLY", "READ", "WRITE", "WRITE ONLY"}


@_parser("smbmap")
def parse_smbmap(data: str) -> list[dict]:
    """smbmap -H output -> share findings (readable/writable shares)."""
    out, host = [], None
    for line in _lines(data):
        ip = _SMB_HOST.match(line)   # only at the start: a share comment may hold "IP: ..." too
        if ip:
            host = ip.group(1)
        # share (may hold spaces), permissions, comment
        cells = [c.strip() for c in re.split(r"\t|  +", line) if c.strip()]
        if host and line[:1].isspace() and len(cells) > 1 and cells[1] in _SMB_PERMS:
            share, perm = cells[:2]
            out.append({"name": f"SMB share: {share} [{perm}]",
                        "severity": "high" if "WRITE" in perm else "medium",
                        "host": host, "matched_at": share, "template": None})
    if not host and "Detected 0 hosts" not in data:
        raise BadOutput("it got no session on the host")
    return out


_SNMP = re.compile(r"^(?P<ip>\S+)\s+\[(?P<comm>[^\]]+)\]\s*(?P<rest>.*)$")


@_parser("onesixtyone")
def parse_snmp(data: str) -> list[dict]:
    """onesixtyone / snmp sweep output -> findings (accepted community strings)."""
    out = []
    for line in _lines(data):
        m = _SNMP.match(line.strip())
        if m and _is_ip(m.group("ip")):
            out.append({"name": f"SNMP community '{m.group('comm')}' accepted", "severity": "high",
                        "host": m.group("ip"), "matched_at": m.group("rest")[:160] or "SNMP responded",
                        "template": None})
    if not out and "Scanning" not in data:
        raise BadOutput("no onesixtyone line in it")
    return out


# --- Wave D: web application tools --------------------------------------

@_parser("feroxbuster", may_be_empty=True)
def parse_feroxbuster(data: str) -> list[dict]:
    """feroxbuster --json output (JSONL) -> findings (discovered paths)."""
    def build(o):
        url, status = o.get("url"), o.get("status")
        if o.get("type") not in (None, "response") or not url:   # skip statistics lines
            return None
        return {"name": url, "severity": "low" if status in (200, 204, 301, 302, 307, 401, 403) else "info",
                "host": _host_of(url), "matched_at": url,
                "template": f"{status} · {o.get('content_length')}b"}

    return _json_findings("feroxbuster", data, ("type", "url"), build)


@_parser("WPScan")
def parse_wpscan(data: str) -> list[dict]:
    """wpscan --format json -> findings (core/plugin vulns, enumerated users)."""
    o = _object(data, "target_url", "target_ip", "scan_aborted")
    if o.get("scan_aborted"):
        raise BadOutput(f"it gave up: {str(o['scan_aborted'])[:200]}")
    host = o.get("target_url") or o.get("target_ip")
    out = []

    def cves(v):   # wpscan writes them without "CVE-"
        return ", ".join(c if c.startswith("CVE-") else f"CVE-{c}" for c in (v.get("references") or {}).get("cve", []))

    parts = [("WordPress core", "core", o.get("version"))]
    parts += [(f"Plugin {name}", name, info) for name, info in (o.get("plugins") or {}).items()]
    themes = dict(o.get("themes") or {})
    if o.get("main_theme"):
        themes[o["main_theme"].get("slug") or "main"] = o["main_theme"]
    parts += [(f"Theme {name}", name, info) for name, info in themes.items()]
    for label, short, info in parts:
        for v in (info or {}).get("vulnerabilities") or []:
            out.append({"name": f"{label}: {v.get('title')}", "severity": "high", "host": host,
                        "matched_at": cves(v) or short, "template": None})
    for kind, name in (("config_backups", "WordPress configuration backup is public"),
                       ("db_exports", "WordPress database export is public")):
        out += [{"name": name, "severity": "high", "host": host, "matched_at": url, "template": None}
                for url in (o.get(kind) or {})]
    if (o.get("vuln_api") or {}).get("error"):
        out.append({"name": "WordPress versions were not checked for known vulnerabilities", "severity": "info",
                    "host": host, "matched_at": "wpscan had no working API token", "template": None})
    users = o.get("users") or {}
    if users:
        out.append({"name": f"{len(users)} WordPress users enumerated", "severity": "info", "host": host,
                    "matched_at": ", ".join(users.keys())[:200], "template": None})
    return out


# "id (GET)", "User-Agent (User-Agent)", "JSON id ((custom) POST)"
_SQLMAP_PARAM = re.compile(r"Parameter: (?P<param>.+) \((?P<method>(?:\(custom\) )?[\w-]+)\)")
_SQLMAP_TYPE = re.compile(r"^\s*Type:\s*(?P<type>.+)$")


@_parser("sqlmap")
def parse_sqlmap(data: str) -> list[dict]:
    """sqlmap output -> findings (one per injectable parameter).

    [CRITICAL] is how sqlmap gives up. It uses it also for "tested, and not injectable"."""
    out, cur = [], None
    for line in _lines(data):
        m = _SQLMAP_PARAM.fullmatch(line.strip())
        if m:
            cur = (m.group("param"), m.group("method"))
            continue
        t = _SQLMAP_TYPE.match(line)
        if t and cur:
            out.append({"name": f"SQL injection: parameter '{cur[0]}' ({cur[1]})", "severity": "high",
                        "host": None, "matched_at": t.group("type").strip(), "template": "SQLi"})
            cur = None   # first type per parameter is enough
    if not out and "not appear to be injectable" not in data:
        why = next((x.split("[CRITICAL]", 1)[1].strip() for x in _lines(data) if "[CRITICAL]" in x), None)
        if why:
            raise BadOutput(f"it gave up: {why[:200]}")
    return out


@_parser("dalfox", may_be_empty=True)
def parse_dalfox(data: str) -> list[dict]:
    """dalfox jsonl output -> XSS findings."""
    def build(o):
        sev = (o.get("severity") or "medium").lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        poc = o.get("poc") or o.get("data") or ""
        # V: the script ran in a browser. R: only the text came back. G: a pattern in the answer.
        label = "XSS" if (o.get("type") or "V") == "V" else "Possible XSS, not verified"
        return {"name": f"{label}: {o.get('message_str') or o.get('inject_type') or 'reflected'}",
                "severity": sev, "host": _host_of(poc),
                "matched_at": poc, "template": o.get("cwe") or "XSS"}

    return _json_findings("dalfox", data, ("poc", "data"), build)


_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


@_parser("OpenAPI")
def parse_openapi(data: str) -> list[dict]:
    """OpenAPI 3.x / Swagger 2.0 JSON -> endpoint dicts (method, path, auth, params)."""
    o = _object(data, "paths")

    def needs_auth(security) -> bool:   # [] is open, and an empty choice in it makes the login optional
        return bool(security) and {} not in security

    out = []
    for path, item in (o.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            params = list(dict.fromkeys(   # those of the path hold for all its methods
                p.get("name") for p in (item.get("parameters") or []) + (op.get("parameters") or []) if p.get("name")))
            for ct in ((op.get("requestBody") or {}).get("content") or {}).values():   # OpenAPI 3 body
                params += list(((ct.get("schema") or {}).get("properties") or {}).keys())
            auth = needs_auth(op["security"] if "security" in op else o.get("security"))
            out.append({"method": method.upper(), "path": path, "auth": auth,
                        "params": [str(p) for p in params if p], "source": "openapi"})
    return out


@_parser("arjun")
def parse_arjun(data: str) -> list[dict]:
    """arjun JSON (url -> {params, method}) -> endpoint dicts with discovered params."""
    out = []
    for url, info in json.loads(data).items():
        out.append({"method": (info.get("method") or "GET").upper(), "path": url, "auth": False,
                    "params": [str(p) for p in info.get("params") or []], "source": "arjun"})
    return out


def _score(value) -> float | None:
    """A CVSS score as a number, or None. The column would keep text or infinity as it is, and then the
    page shows markup, and the workspace and the report fail to open."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


@_parser("Nessus")
def parse_nessus(data: str) -> list[dict]:
    """Nessus .nessus XML -> vulnerability dicts (one per CVE; info items dropped)."""
    root = _xml(data, "NessusClientData_v2")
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


@_parser("ZAP")
def parse_zap(data: str) -> list[dict]:
    """OWASP ZAP (or Burp) JSON report -> findings."""
    o = _object(data, "site")
    out = []
    sites = o.get("site") or []
    for site in [sites] if isinstance(sites, dict) else sites:
        host = site.get("@name") or site.get("name")
        for a in (site.get("alerts") or []):
            if str(a.get("confidence")) == "0":   # marked as a false positive by the tester
                continue
            risk = (a.get("riskdesc") or "info").split()[0].lower()
            inst = a.get("instances") or []
            out.append({"name": a.get("name") or a.get("alert"), "severity": _ZAP_SEV.get(risk, "info"),
                        "host": host, "matched_at": (inst[0].get("uri") if inst else None), "template": "ZAP"})
    return out


# --- Wave F: credential / AD-depth tools --------------------------------
# IMPORTANT: none of these capture a password or hash. They record identities
# only — which account was found/validated/captured — never the secret itself.

# "[+] VALID LOGIN:\t user@domain:password". The name ends at the first ":", the rest is the password
_KERB_LOGIN = re.compile(r"\[\+\] VALID LOGIN(?: WITH ERROR)?:\s+(?P<who>[^:\s]+):")


@_parser("kerbrute")
def parse_kerbrute(data: str) -> list[dict]:
    """kerbrute output -> credentials for VALID LOGIN lines (password NOT stored)."""
    out = []
    for line in _lines(data):
        m = _KERB_LOGIN.search(line[:1000])
        if m:
            who = m["who"].replace("/", "\\")
            if "\\" in who:
                domain, user = who.split("\\", 1)
            else:
                user, _, domain = who.partition("@")
            out.append({"protocol": "kerberos", "host": domain, "domain": domain or None, "user": user,
                        "admin": False, "valid": True})
    if not out and "Done! Tested" not in data:
        raise BadOutput("it did not finish")
    return out


def _roast_failed(data: str) -> None:
    """impacket prints its errors to stdout, next to an empty result."""
    if "No entries found" not in data and "doesn't have UF_DONT_REQUIRE_PREAUTH" not in data:
        why = next((x.strip()[3:].strip() for x in _lines(data) if x.strip().startswith("[-]")), "no ticket in it")
        raise BadOutput(why[:200])


# RC4: $krb5tgs$23$*user$REALM$spn*$...   AES: $krb5tgs$18$user$REALM$*spn*$...
_SPN_HASH = re.compile(r"\$krb5tgs\$\d+\$\*?(?P<user>[^$*]+\$?)\$(?P<domain>[^$*]+)\$")


@_parser("GetUserSPNs")
def parse_getuserspns(data: str) -> list[dict]:
    """impacket GetUserSPNs output -> Kerberoastable findings (TGS hash NOT stored)."""
    out, seen = [], set()
    for line in _lines(data):
        m = _SPN_HASH.match(line.strip())
        if m and m.groups() not in seen:
            seen.add(m.groups())
            out.append({"name": f"Kerberoastable: {m.group('user')}@{m.group('domain')}", "severity": "high",
                        "host": None, "matched_at": "TGS ticket captured — crack offline", "template": "T1558.003"})
    if not out:
        _roast_failed(data)
    return out


# $krb5asrep$23$user@REALM:...   AES: $krb5asrep$18$user$REALM$...   -format john has no number
_ASREP_HASH = re.compile(r"\$krb5asrep\$(?:\d+\$)?(?P<user>[^@:$]+)[@$](?P<domain>[^:$]+)[:$]")


@_parser("GetNPUsers")
def parse_getnpusers(data: str) -> list[dict]:
    """impacket GetNPUsers output -> AS-REP roastable findings (hash NOT stored)."""
    out, seen = [], set()
    for line in _lines(data):
        m = _ASREP_HASH.match(line.strip())
        if m and m.groups() not in seen:
            seen.add(m.groups())
            out.append({"name": f"AS-REP roastable: {m.group('user')}@{m.group('domain')}", "severity": "high",
                        "host": None, "matched_at": "no Kerberos pre-auth — crack offline", "template": "T1558.004"})
    if not out:
        _roast_failed(data)
    return out


# domain\user:rid:lmhash:nthash:::  — the two 32-hex hashes are matched but NEVER captured
_SECRETSDUMP = re.compile(r"^(?:(?P<domain>[^\\/:]+)[\\/])?(?P<user>[^:]+):(?P<rid>\d+):[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::")


@_parser("secretsdump")
def parse_secretsdump(data: str) -> list[dict]:
    """impacket secretsdump output -> credentials (identity only; hashes discarded)."""
    out = []
    for line in _lines(data):
        m = _SECRETSDUMP.match(line.strip())
        if m and not re.search(r"_history\d+$", m["user"]):   # an old password of the same account
            user = m.group("user")
            out.append({"protocol": "ntlm", "host": m.group("domain") or "", "domain": m.group("domain"),
                        "user": user, "admin": m.group("rid") == "500" or user.lower() == "administrator",
                        "valid": True})
    if not out:
        raise BadOutput("no account line in it")
    return out


# "[SMB] NTLMv2-SSP Username : ACME\bob". Also NTLMv1, and "Basic" or "Cleartext" for passwords sent open.
# The session log puts the time and " - " in front.
_RESP_USER = re.compile(r"(?:[^\[]{0,40} - )?\[[\w-]+\]\s+(?P<kind>[\w-]+) Username\s*:\s*"
                        r"(?:(?P<domain>[^\\/:]+)[\\/])?(?P<user>\S[^\\/:]*)$", re.I)


@_parser("Responder")
def parse_responder(data: str) -> list[dict]:
    """Responder log -> the accounts it captured (hash or password NOT stored).

    valid is False: a captured challenge proves that someone used the account, not that we can."""
    out, seen = [], set()
    for line in _lines(data):
        m = _RESP_USER.match(line.strip())
        if m and (m.group("domain"), m.group("user")) not in seen:
            seen.add((m.group("domain"), m.group("user")))
            out.append({"protocol": "netntlm" if m["kind"].upper().startswith("NTLM") else m["kind"].lower(),
                        "host": m.group("domain") or "", "domain": m.group("domain"),
                        "user": m.group("user"), "admin": False, "valid": False})
    if not out and not re.search(r"^\s*\[[\w+*!-]+\]", data, re.M):
        raise BadOutput("no Responder line in it")
    return out


def _ldap_files(entries: list[dict]) -> dict:
    o: dict = {"users": [], "groups": [], "computers": []}
    for e in entries:
        a = {k: v[0] if isinstance(v, list) and len(v) == 1 else v for k, v in e["attributes"].items()}
        classes = a.get("objectClass") or []
        kind = "computers" if "computer" in classes else "groups" if "group" in classes else \
            "users" if "user" in classes or "sAMAccountName" in a else None
        if kind:
            o[kind].append(a)
        o["domain"] = o.get("domain") or ".".join(re.findall(r"DC=([^,]+)", e.get("dn") or "", re.I)) or None
    return o


@_parser("ldapdomaindump")
def parse_ldapdomaindump(data: str) -> list[dict]:
    """ldapdomaindump JSON -> findings (enum summary + risky account flags).

    The tool writes domain_users.json, domain_groups.json and so on: lists of
    {"dn": ..., "attributes": {name: [values]}}. An object with all three is read too."""
    o = _ldap_files(_array(data, "attributes")) if data.lstrip().startswith("[") \
        else _object(data, "users", "groups", "computers")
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


@_parser("PingCastle")
def parse_pingcastle(data: str) -> list[dict]:
    """PingCastle XML -> findings (one per risk rule; severity from points)."""
    root = _xml(data, "HealthcheckData")
    domain = root.findtext("DomainFQDN")
    out = []
    for r in root.iter("HealthcheckRiskRule"):
        try:
            pts = int(r.findtext("Points") or 0)
        except ValueError:
            pts = 0
        sev = "high" if pts >= 30 else "medium" if pts >= 15 else "low"
        out.append({"name": f"PingCastle: {r.findtext('RiskId') or r.findtext('Category')}",
                    "severity": sev, "host": domain,
                    "matched_at": (r.findtext("Rationale") or "")[:200], "template": r.findtext("Category")})
    return out


_POT_LINE = re.compile(r"[^\s:]{13,}:|[^\s:]*::[^\s:]*:[0-9a-fA-F]{16}:")   # a hash, or a NetNTLM "user::domain:..."


@_parser("hashcat")
def parse_hashcat_potfile(data: str) -> list[dict]:
    """hashcat potfile -> a single count finding. Plaintext and hashes are NOT stored."""
    n = sum(1 for line in _lines(data) if _POT_LINE.match(line))
    if not n:
        raise BadOutput("no hash:password line in it")
    return [{"name": f"{n} password hash(es) cracked offline", "severity": "high", "host": None,
             "matched_at": "hashcat potfile (plaintext not stored)", "template": "T1110.002"}]


# --- Wave G: cloud & container ------------------------------------------

_CLOUD_LEVEL = {"danger": "high", "warning": "medium", "info": "info"}


@_parser("ScoutSuite")
def parse_scoutsuite(data: str) -> list[dict]:
    """ScoutSuite results -> cloud posture findings (only rules with flagged resources)."""
    s = data.strip()
    if s.startswith("scoutsuite_results"):              # real output wraps JSON as JS
        s = s.split("=", 1)[1].strip().rstrip(";")
    o = _object(s, "services")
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


@_parser("Prowler")
def parse_prowler(data: str) -> list[dict]:
    """Prowler JSON -> findings for FAIL checks."""
    out = []
    for c in _array(data, "Status", "status_code"):
        if (c.get("Status") or c.get("status_code") or "").upper() not in ("FAIL", "FAILED"):
            continue
        if c.get("status") == "Suppressed":   # muted by the owner of the account
            continue
        sev = (c.get("Severity") or c.get("severity") or "medium").lower().replace("informational", "info")
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "medium"
        # since version 4 the JSON is OCSF, with other names for the same things
        info, res = c.get("finding_info") or {}, (c.get("resources") or [{}])[0]
        check = c.get("CheckID") or c.get("check_id") or (c.get("metadata") or {}).get("event_code")
        out.append({"name": f"Prowler: {c.get('CheckTitle') or c.get('check_title') or info.get('title') or check}",
                    "severity": sev,
                    "host": c.get("ServiceName") or c.get("service_name") or (res.get("group") or {}).get("name"),
                    "matched_at": c.get("ResourceId") or c.get("resource_id") or res.get("uid") or res.get("name"),
                    "template": check})
    return out


# --- Wave I: post-exploitation (document-only; operator's own tool output) ----

_CVE_RE = re.compile(r"CVE-\d{4}-\d+")


@_parser("linpeas")
def parse_linpeas(data: str) -> list[dict]:
    """linpeas/winpeas output -> local privilege-escalation lead findings.

    Keeps lines flagged '[+]'; severity from linpeas' own confidence wording.
    """
    out = []
    for line in _lines(data):
        line = line.strip()
        if not line.startswith("[+]"):
            continue
        text = line[3:].strip()
        low = text.lower().replace("less probable", "")
        sev = ("high" if ("99%" in low or "probable" in low or "pwnkit" in low) else
               "medium" if "possible" in low else "info")
        cve = _CVE_RE.search(text)
        out.append({"name": f"linpeas: {text}", "severity": sev, "host": None,
                    "matched_at": "local privilege-escalation lead", "template": cve.group(0) if cve else None})
    return out


@_parser("Metasploit loot")
def parse_msf_loot(data: str) -> list[dict]:
    """Metasploit loot JSON -> loot items (reference only; no secret content stored)."""
    out = []
    for item in _array(data, "path", "info", "type"):
        out.append({"name": item.get("info") or item.get("type") or item.get("path") or "?",
                    "host": item.get("host"), "kind": item.get("type") or "loot", "notes": item.get("path")})
    return out


@_parser("Sliver")
def parse_sliver_sessions(data: str) -> list[dict]:
    """C2 (Sliver) session export -> findings documenting active footholds."""
    out = []
    for s in _array(data, "ID", "Hostname"):
        host = s.get("Hostname") or s.get("RemoteAddress")
        state = "Ended" if s.get("IsDead") else "Active"
        out.append({"name": f"{state} C2 session: {s.get('Username')}@{host}", "severity": "info",
                    "host": host, "matched_at": f"{s.get('OS', '')} · {s.get('RemoteAddress', '')}".strip(" ·"),
                    "template": "session"})
    return out


# used when the scanner gives a severity and no score
_TRIVY_CVSS = {"CRITICAL": 9.8, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 3.0}


@_parser("Trivy")
def parse_trivy(data: str) -> list[dict]:
    """Trivy JSON -> vulnerability dicts (image/IaC scan)."""
    o = _object(data, "Results", "ArtifactName")   # an image without packages has no Results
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
        # configuration mistakes and secrets have no CVE and no score. The secret itself is not kept.
        for kind, rows in (("configuration", res.get("Misconfigurations")), ("secret in a file", res.get("Secrets"))):
            for m in rows or []:
                if m.get("Status", "FAIL") == "FAIL":
                    out.append({"cve": m.get("ID") or m.get("RuleID") or "TRIVY",
                                "cvss": _TRIVY_CVSS.get((m.get("Severity") or "").upper()),
                                "title": m.get("Title"), "host": target, "service": kind})
    return out


@_parser("grype")
def parse_grype(data: str) -> list[dict]:
    """grype JSON (image / directory / SBOM scan) -> vulnerability dicts."""
    o = _object(data, "matches")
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


@_parser("ssh-audit")
def parse_ssh_audit(data: str) -> list[dict]:
    """ssh-audit JSON -> SSH config findings: weak/broken algorithms + known CVEs for the banner."""
    o = _object(data, "kex", "banner")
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
