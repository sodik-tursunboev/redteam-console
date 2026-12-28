"""Map observed findings / AD edges / actions to MITRE ATT&CK techniques.

Pure: derives an ATT&CK coverage summary from the workspace, graph edges and the
persistence register. Deliberately a small, defensible mapping for the tools the
console integrates — extend as tools are added.
"""
from __future__ import annotations

# (substring in finding name, (tactic, technique id, technique name))
_FINDING = [
    ("sql injection", ("Initial Access", "T1190", "Exploit Public-Facing Application")),
    ("xss", ("Initial Access", "T1190", "Exploit Public-Facing Application")),
    ("kerberoast", ("Credential Access", "T1558.003", "Kerberoasting")),
    ("as-rep", ("Credential Access", "T1558.004", "AS-REP Roasting")),
    ("dcsync", ("Credential Access", "T1003.006", "OS Credential Dumping: DCSync")),
    ("null session", ("Discovery", "T1135", "Network Share Discovery")),
    ("smb share", ("Collection", "T1039", "Data from Network Shared Drive")),
    ("snmp community", ("Collection", "T1602.001", "Data from Configuration Repository: SNMP (MIB Dump)")),
    ("valid credential", ("Initial Access", "T1078", "Valid Accounts")),
    ("adcs", ("Credential Access", "T1649", "Steal or Forge Authentication Certificates")),
    ("rbcd", ("Privilege Escalation", "T1098", "Account Manipulation")),
    ("cracked offline", ("Credential Access", "T1110.002", "Brute Force: Password Cracking")),
    ("ldap enum", ("Discovery", "T1087.002", "Account Discovery: Domain Account")),
]

# graph edge type -> technique
_EDGE = {
    "DCSync": ("Credential Access", "T1003.006", "OS Credential Dumping: DCSync"),
    "AllowedToAct": ("Privilege Escalation", "T1098", "Account Manipulation"),
    "ADCS-ESC1": ("Credential Access", "T1649", "Steal or Forge Authentication Certificates"),
    "HasSession": ("Lateral Movement", "T1550", "Use Alternate Authentication Material"),
    "GenericAll": ("Privilege Escalation", "T1098", "Account Manipulation"),
    "GenericWrite": ("Privilege Escalation", "T1098", "Account Manipulation"),
    "WriteDacl": ("Privilege Escalation", "T1098", "Account Manipulation"),
}


# credential source tool -> technique
_CRED_TOOL = {
    "secretsdump": ("Credential Access", "T1003", "OS Credential Dumping"),
    "responder": ("Credential Access", "T1557.001", "LLMNR/NBT-NS Poisoning and SMB Relay"),
    "kerbrute": ("Credential Access", "T1110.003", "Brute Force: Password Spraying"),
}


# word in the operator's label for what was placed -> technique; an unknown label claims none
_PERSISTENCE = [
    (("task", "cron", "timer"), ("Persistence", "T1053", "Scheduled Task/Job")),
    (("web shell", "webshell"), ("Persistence", "T1505.003", "Server Software Component: Web Shell")),
    (("ssh key", "authorized_keys"), ("Persistence", "T1098.004", "Account Manipulation: SSH Authorized Keys")),
    (("run key", "registry", "startup"), ("Persistence", "T1547.001", "Registry Run Keys / Startup Folder")),
    (("service",), ("Persistence", "T1543", "Create or Modify System Process")),
    (("account", "user"), ("Persistence", "T1136", "Create Account")),
]


def observed(workspace: dict, edges, persistence: dict | None = None) -> list[dict]:
    """Return observed techniques: [{tactic, id, name, count}], sorted by id."""
    hits: dict[str, dict] = {}

    def bump(t):
        tactic, tid, name = t
        h = hits.setdefault(tid, {"tactic": tactic, "id": tid, "name": name, "count": 0})
        h["count"] += 1

    for f in workspace.get("findings", []):
        nm = (f.get("name") or "").lower()
        for key, tech in _FINDING:
            if key in nm:
                bump(tech)
                break

    for c in workspace.get("credentials", []):
        tech = _CRED_TOOL.get(c.get("tool"))
        if tech:
            bump(tech)

    for _src, _dst, etype in (edges or []):
        tech = _EDGE.get(etype)
        if tech:
            bump(tech)

    for item in (persistence or {}).get("items", []):
        label = (item.get("mechanism") or "").lower()
        tech = next((t for words, t in _PERSISTENCE if any(w in label for w in words)), None)
        if tech:
            bump(tech)

    return sorted(hits.values(), key=lambda h: h["id"])
