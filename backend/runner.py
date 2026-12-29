"""Tool runner: the ONLY path from the app to a target.

Every run is scope-checked first (fails closed): the target is parsed strictly, and
the tool only ever gets what was checked, never the raw input. It then either starts the
real tool or — in sample mode — replays a saved sample so the console still demos
offline. A live run never falls back to the sample. Output is parsed and written
to the workspace, and every run (allowed or blocked) lands on the timeline.

A tool reads its output either from stdout (nmap, nuclei) or from a temp file it
writes (ffuf). The argv builder gets a context with .target/.out/.wordlist and
ignores what it doesn't need.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

import db
import parsers
import scope
import webimport

SAMPLES = os.path.join(os.path.dirname(__file__), "samples")


# -sV: without the version of a service no live scan could ever match a known CVE. The light form
# found the same as the full one in a test, in 26 s and not 98 s on a port that never answers.
def _nmap_argv(c):
    return ["nmap", "-oX", "-", "-Pn", "-T4", "-sV", "--version-light", c.target]


# A target can answer with a redirect to a host that nobody checked. Most tools here only report it;
# nuclei, whatweb, sqlmap and arjun follow it unless told otherwise, so they are told otherwise.
# -ni: by default nuclei has the target call public servers of its makers, which then see the
# client's address. The cost: bugs that only show in such a call are not found.
def _nuclei_argv(c):
    return ["nuclei", "-jsonl", "-silent", "-dr", "-ni", "-u", c.target]


def _ffuf_argv(c):
    return ["ffuf", "-u", c.target.rstrip("/") + "/FUZZ", "-w", c.wordlist,
            "-of", "json", "-o", c.out, "-s"]


# Wave B recon tools. Live argv is best-effort; the sample path is the tested one.
def _masscan_argv(c):
    return ["masscan", c.target, "-p1-1000", "--rate", "1000", "-oJ", c.out]


def _httpx_argv(c):
    return ["httpx", "-u", c.target, "-json", "-silent"]


def _whatweb_argv(c):
    return ["whatweb", "--log-json=-", "--follow-redirect=same-site", c.target]


def _subfinder_argv(c):
    return ["subfinder", "-d", c.target, "-silent"]


def _dnsx_argv(c):
    return ["dnsx", "-silent", "-a", "-resp", "-json", "-d", c.target]


def _gowitness_argv(c):
    return ["gowitness", "scan", "single", "-u", c.target, "--write-jsonl", "--write-jsonl-file", c.out]


# read: "stdout" -> parse the process stdout; "file" -> parse a temp file the tool wrote.
# phase: where the tool sits on the kill chain. kind: how its output is stored.
TOOLS = {
    "nmap":    {"bin": "nmap",   "argv": _nmap_argv,   "read": "stdout", "phase": "recon",
                "parse": parsers.parse_nmap_xml,     "sample": "nmap_sample.xml",    "kind": "hosts"},
    "nuclei":  {"bin": "nuclei", "argv": _nuclei_argv, "read": "stdout", "phase": "recon",
                "parse": parsers.parse_nuclei_jsonl, "sample": "nuclei_sample.jsonl", "kind": "findings"},
    "ffuf":    {"bin": "ffuf",   "argv": _ffuf_argv,   "read": "file", "needs_wordlist": True,
                "phase": "recon",
                "parse": parsers.parse_ffuf_json,    "sample": "ffuf_sample.json",   "kind": "findings"},
    "masscan": {"bin": "masscan", "argv": _masscan_argv, "read": "file", "phase": "recon",
                "parse": parsers.parse_masscan,      "sample": "masscan_sample.json", "kind": "hosts"},
    "httpx":   {"bin": "httpx",  "argv": _httpx_argv,  "read": "stdout", "phase": "recon",
                "parse": parsers.parse_httpx,        "sample": "httpx_sample.jsonl", "kind": "findings"},
    "whatweb": {"bin": "whatweb", "argv": _whatweb_argv, "read": "stdout", "phase": "recon",
                "parse": parsers.parse_whatweb,      "sample": "whatweb_sample.json", "kind": "findings"},
    "subfinder": {"bin": "subfinder", "argv": _subfinder_argv, "read": "stdout", "phase": "recon",
                  "passive": True,  # OSINT — queries public sources, never contacts the target
                  "parse": parsers.parse_subfinder, "sample": "subfinder_sample.txt", "kind": "hosts"},
    "dnsx":    {"bin": "dnsx",   "argv": _dnsx_argv,   "read": "stdout", "phase": "recon",
                "dns_only": True,  # asks DNS servers, never connects to the address it finds
                "parse": parsers.parse_dnsx,         "sample": "dnsx_sample.jsonl",  "kind": "hosts"},
    "gowitness": {"bin": "gowitness", "argv": _gowitness_argv, "read": "file", "phase": "recon",
                  "parse": parsers.parse_gowitness, "sample": "gowitness_sample.json", "kind": "loot"},
    # Wave C: enumeration (all produce findings). Live argv best-effort; sample is tested.
    "nikto":   {"bin": "nikto", "argv": lambda c: ["nikto", "-h", c.target, "-Format", "json", "-o", "-"],
                "read": "stdout", "phase": "enum", "parse": parsers.parse_nikto,
                "sample": "nikto_sample.json", "kind": "findings"},
    "enum4linux": {"bin": "enum4linux-ng", "argv": lambda c: ["enum4linux-ng", "-A", "-oJ", "-", c.target],
                   "read": "stdout", "phase": "enum", "parse": parsers.parse_enum4linux,
                   "sample": "enum4linux_sample.json", "kind": "findings"},
    "testssl": {"bin": "testssl.sh", "argv": lambda c: ["testssl.sh", "--jsonfile-pretty", "-", "--quiet", c.target],
                "read": "stdout", "phase": "enum", "parse": parsers.parse_testssl,
                "sample": "testssl_sample.json", "kind": "findings"},
    "smbmap":  {"bin": "smbmap", "argv": lambda c: ["smbmap", "-H", c.target],
                "read": "stdout", "phase": "enum", "parse": parsers.parse_smbmap,
                "sample": "smbmap_sample.txt", "kind": "findings"},
    "snmp":    {"bin": "onesixtyone", "argv": lambda c: ["onesixtyone", c.target, "public"],
                "read": "stdout", "phase": "enum", "parse": parsers.parse_snmp,
                "sample": "snmp_sample.txt", "kind": "findings"},
    # SSH configuration review: weak kex/cipher/mac/host-key algorithms + banner CVEs. READ.
    "sshaudit": {"bin": "ssh-audit", "argv": lambda c: ["ssh-audit", "-j", c.target],
                 "read": "stdout", "phase": "enum", "parse": parsers.parse_ssh_audit,
                 "sample": "sshaudit_sample.json", "kind": "findings"},
    # Wave D: web app. sqlmap/dalfox are WRITE — a live run needs explicit approval.
    "feroxbuster": {"bin": "feroxbuster", "argv": lambda c: ["feroxbuster", "-u", c.target, "--json", "--silent"],
                    "read": "stdout", "phase": "web", "parse": parsers.parse_feroxbuster,
                    "sample": "feroxbuster_sample.jsonl", "kind": "findings"},
    "wpscan":  {"bin": "wpscan", "argv": lambda c: ["wpscan", "--url", c.target, "--format", "json"],
                "read": "stdout", "phase": "web", "parse": parsers.parse_wpscan,
                "sample": "wpscan_sample.json", "kind": "findings"},
    "sqlmap":  {"bin": "sqlmap", "argv": lambda c: ["sqlmap", "-u", c.target, "--batch", "--ignore-redirects"],
                "read": "stdout", "phase": "web", "risk": "WRITE", "parse": parsers.parse_sqlmap,
                "sample": "sqlmap_sample.txt", "kind": "findings"},
    "dalfox":  {"bin": "dalfox", "argv": lambda c: ["dalfox", "url", c.target, "--format", "jsonl"],
                "read": "stdout", "phase": "web", "risk": "WRITE", "parse": parsers.parse_dalfox,
                "sample": "dalfox_sample.jsonl", "kind": "findings"},
    "arjun":   {"bin": "arjun", "argv": lambda c: ["arjun", "-u", c.target, "--disable-redirects", "-oJ", "/dev/stdout"],
                "read": "stdout", "phase": "web", "parse": parsers.parse_arjun,
                "sample": "arjun_sample.json", "kind": "endpoints"},
    # Real logins: each wrong password counts towards the account's lockout, and an admin login is
    # logged as one. So a live run needs approval, like the spray below.
    "netexec": {"bin": "nxc",    "read": "stdout", "needs_creds": True, "phase": "foothold", "risk": "WRITE",
                "parse": parsers.parse_netexec,      "sample": "netexec_sample.txt", "kind": "creds"},
    # Wave F: credential / AD-depth. kerbrute spray is WRITE (lockout risk). Without --dc it would
    # ask DNS for a domain controller and spray that one, unchecked.
    "kerbrute": {"bin": "kerbrute", "argv": lambda c: ["kerbrute", "passwordspray", "--dc", c.target, "-d", c.target,
                                                       "users.txt", "Spring2026!"],
                 "read": "stdout", "phase": "foothold", "risk": "WRITE", "parse": parsers.parse_kerbrute,
                 "sample": "kerbrute_sample.txt", "kind": "creds"},
    "getuserspns": {"bin": "GetUserSPNs.py", "argv": lambda c: ["GetUserSPNs.py", "-request", "-dc-host", c.target],
                    "read": "stdout", "phase": "foothold", "parse": parsers.parse_getuserspns,
                    "sample": "getuserspns_sample.txt", "kind": "findings"},
    "getnpusers": {"bin": "GetNPUsers.py", "argv": lambda c: ["GetNPUsers.py", "-request", "-dc-host", c.target],
                   "read": "stdout", "phase": "foothold", "parse": parsers.parse_getnpusers,
                   "sample": "getnpusers_sample.txt", "kind": "findings"},
}


MAX_OUTPUT = 64 * 1024 * 1024  # bytes read back from one tool; the target decides how much it prints
_running: set[subprocess.Popen] = set()
_closing = threading.Event()


class _NoResult(Exception):
    """Why the output of a tool cannot be used, in words for the timeline."""


def _kill_tree(proc: subprocess.Popen) -> None:
    """Stop a tool and everything it started: testssl.sh runs openssl, gowitness runs a browser."""
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:  # nothing left in the group
            pass
    elif proc.poll() is None:
        subprocess.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe"),
                        "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        proc.kill()


def stop_all() -> None:
    """Stop every running tool and start no new one. For when the console itself is stopped."""
    _closing.set()
    for proc in list(_running):
        _kill_tree(proc)


def _text(f) -> str:
    data = f.read(MAX_OUTPUT + 1)
    if len(data) > MAX_OUTPUT:
        raise _NoResult(f"more than {MAX_OUTPUT // 1024 // 1024} MB of output")
    # "replace": a target must not be able to hide a result by sending one byte that is not UTF-8.
    # Line ends stay as they are: a lone carriage return in a banner must not become a new line
    return data.decode("utf-8", "replace")


def _run(argv: list[str], timeout: int) -> tuple[str, int]:
    """Run one tool, without a shell, and return what it printed and its exit code. It gets no
    input: nuclei and httpx would read more targets from it. Whatever it started ends with it."""
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                                start_new_session=True)  # its own process group, for _kill_tree
        _running.add(proc)
        try:
            end = time.monotonic() + timeout
            while proc.poll() is None and not _closing.is_set():
                if time.monotonic() >= end:
                    raise subprocess.TimeoutExpired(argv[0], timeout)
                if os.fstat(out.fileno()).st_size > MAX_OUTPUT:
                    break
                try:
                    proc.wait(0.2)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            _kill_tree(proc)
            proc.wait()
            _running.discard(proc)
        if _closing.is_set():
            raise _NoResult("stopped, because the console was closed")
        out.seek(0)
        printed = _text(out)
        if proc.returncode < 0:  # POSIX: out of memory, or someone stopped it. The output is cut off
            raise _NoResult(f"killed by signal {-proc.returncode}")
        return printed, proc.returncode


_NXC_PROTOCOLS = ("smb", "winrm", "ssh", "ldap", "mssql")


def _netexec_live(target: str, creds: str, protocol: str, timeout: int) -> tuple[str, int]:
    """Live NetExec run. Passwords are written to a temp file used only for the
    test, then deleted — they are never stored, parsed, or logged.
    # ponytail: untested in this env (no nxc on Windows); the parser is the
    #           verified part. The live argv is a standard NetExec invocation.
    """
    pairs = [c.split(":", 1) for c in creds.splitlines() if ":" in c]
    files = []
    try:
        for column in ([user.strip() for user, _ in pairs], [password for _, password in pairs]):
            fd, path = tempfile.mkstemp()  # only this account can read it
            files.append(path)
            with open(fd, "w", encoding="utf-8") as f:  # closes fd: Windows cannot delete an open file
                f.writelines(line + "\n" for line in column)
        # --no-bruteforce: line 1 with line 1, not every password on every account, which locks accounts
        argv = ["nxc", protocol, target, "-u", files[0], "-p", files[1], "--no-bruteforce", "--continue-on-success"]
        return _run(argv, timeout)
    finally:
        for path in files:
            os.unlink(path)


def _was_tried(c: dict, creds: str, target: str) -> bool:
    """A server picks the name that nxc prints for it, so it can print a login line of its own. Keep
    only accounts we sent, on the address we sent them to."""
    names = {re.split(r"[\\/]", x.split(":", 1)[0].strip())[-1].split("@")[0].lower()
             for x in creds.splitlines() if ":" in x}
    return c["user"].lower() in names and (scope.is_name(target) or scope.in_scope(c["host"], [target]))


# What each tool is given of the checked target. Everything else gets the bare host (or range).
_URL_TOOLS = {"nuclei", "ffuf", "httpx", "whatweb", "gowitness", "nikto", "testssl",
              "feroxbuster", "wpscan", "sqlmap", "dalfox", "arjun"}
_PORT_TOOLS = {"sshaudit"}


def _for_tool(tool: str, t: scope.Target) -> str:
    if tool in _URL_TOOLS:
        return t.text
    if tool in _PORT_TOOLS and t.port:
        return f"[{t.host}]:{t.port}" if ":" in t.host else f"{t.host}:{t.port}"
    return t.host


def _addresses(host: str) -> list[str]:
    """Every IP a hostname points to; empty if it does not resolve."""
    try:
        return sorted({info[4][0].split("%")[0] for info in socket.getaddrinfo(host, None)})
    except (OSError, UnicodeError):
        return []


def _excluded_address(host: str, entries: list[str]) -> str | None:
    """Why a live run must not contact this hostname, judged by where it points. None if it may.

    # ponytail: the tool looks the name up again, so a DNS record that changes in between is
    #           not caught. Handing tools the IP instead would break virtual hosts and Kerberos.
    """
    if not scope.is_name(host) or not scope.excludes_addresses(entries):
        return None
    found = _addresses(host)
    if not found:
        return f"{host} does not resolve, so it cannot be checked against the excluded addresses"
    hit = next((ip for ip in found if scope.is_excluded(ip, entries)), None)
    return f"{host} points to {hit}, which is excluded" if hit else None


class OutOfScope(Exception):
    pass


class ToolFailed(Exception):
    """The tool ran but timed out, crashed or gave output that cannot be read."""


class NeedsApproval(Exception):
    """A live write/active test was requested without approval."""


def _wordlist(path: str) -> str:
    """The wordlist as one absolute file path. ffuf also reads "file:KEYWORD" and "file,file": with
    the target's host as the keyword, lines of the file would replace the host that was checked."""
    full = os.path.abspath(path)
    if not os.path.isfile(full) or any(c in os.path.splitdrive(full)[1] for c in ":,"):
        raise ValueError("the wordlist must be one existing file, with no ':' or ',' in its path")
    return full


def _raw_output(spec: dict, target: str, wordlist: str | None, timeout: int) -> tuple[str, int]:
    """Run the tool and return (raw_output, exit code)."""
    out_path = None
    try:
        if spec["read"] == "file":
            fd, out_path = tempfile.mkstemp(suffix=".json")
            os.close(fd)
        ctx = SimpleNamespace(target=target, out=out_path, wordlist=wordlist)
        printed, code = _run(spec["argv"](ctx), timeout)
        if spec["read"] == "stdout":
            return printed, code
        with open(out_path, "rb") as f:
            return _text(f), code
    finally:
        if out_path and os.path.exists(out_path):
            os.unlink(out_path)


def _store(conn, eid: int, tool: str, kind: str, parsed: list[dict]) -> str:
    """Write the parsed results to the workspace and return the summary for the timeline."""
    if kind == "hosts":
        for h in parsed:
            hid = db.upsert_host(conn, eid, h["address"], h["hostnames"])
            for s in h["services"]:
                db.upsert_service(conn, hid, s)
        count = sum(len(h["services"]) for h in parsed)
        summary = f"{len(parsed)} hosts, {count} open services"
    elif kind == "creds":
        valid = [c for c in parsed if c.get("valid")]
        admins = sum(1 for c in valid if c.get("admin"))
        for c in valid:
            db.add_credential(conn, eid, c, tool)
        webimport.store_findings(conn, eid, tool, [{
            "name": "valid credential: " + ((c.get("domain") + "\\") if c.get("domain") else "") + c["user"],
            "severity": "high" if c.get("admin") else "medium",
            "host": c.get("host"),
            "matched_at": f"{c.get('protocol')}" + (" · admin access" if c.get("admin") else ""),
            "template": None,
        } for c in valid])
        summary = f"{len(valid)} valid credentials ({admins} admin)"  # no passwords in the summary
    elif kind == "loot":
        for it in parsed:
            db.add_loot(conn, eid, it["name"], it.get("host"), it.get("kind"), None, it.get("notes"))
        summary = f"{len(parsed)} loot items"
    elif kind == "endpoints":
        for ep in parsed:
            db.upsert_endpoint(conn, eid, ep)
        summary = f"{len(parsed)} endpoints"
    else:
        new = webimport.store_findings(conn, eid, tool, parsed)
        summary = f"{len(parsed)} findings{webimport.known_note(len(parsed), new)}"
    return summary


def run_tool(conn, eng: dict, tool: str, target: str,
             use_sample: bool = False, wordlist: str | None = None,
             creds: str | None = None, protocol: str | None = None,
             approved: bool = False, timeout: int = 300) -> dict:
    if tool not in TOOLS:
        raise ValueError(f"unknown tool: {tool}")
    spec = TOOLS[tool]
    # --- the gate -------------------------------------------------------
    # Passive/OSINT tools (e.g. subfinder) query public sources and never contact
    # the target, so they are not scope-gated. Everything else fails closed.
    def refuse(why: str):
        db.add_event(conn, eng["id"], "BLOCKED", f"{tool} refused: {why}")
        raise OutOfScope(f"{tool} refused: {why}")

    try:
        parsed_target = scope.parse_target(target)
    except scope.BadTarget as exc:
        refuse(str(exc))
    if not spec.get("passive") and not scope.in_scope(parsed_target.host, eng["scope"]):
        bad = [e for e in scope.unreadable(eng["scope"]) if e.strip().startswith("!") and e.strip("! ")]
        if bad:
            refuse(f"the scope has an exclusion that cannot be read ({', '.join(bad)}). "
                   "Create a new engagement with it corrected")
        refuse(f"{parsed_target.host} is out of scope" + (
            " (a range must be fully in scope and hold no excluded address)" if "/" in parsed_target.host else ""))
    target = _for_tool(tool, parsed_target)  # from here on, only the checked form

    # --- write approval -------------------------------------------------
    # A WRITE/active test changes target state. A live run (use_sample=False) must
    # be explicitly approved; sample mode replays saved output and is always allowed.
    if spec.get("risk") == "WRITE" and not use_sample and not approved:
        db.add_event(conn, eng["id"], "INFO", f"{tool} live run blocked — approval required")
        why = ("logs in with every credential you give it, and wrong ones can lock accounts"
               if tool in ("netexec", "kerbrute") else "can change data on the target")
        raise NeedsApproval(f"{tool} {why}. A live run needs approval: tick 'approve live' for this run "
                            "(sample mode needs none)")

    want_live = not use_sample
    if want_live and shutil.which(spec["bin"]) is None:
        raise ValueError(f"{spec['bin']} is not installed here, so {tool} cannot run live. "
                         "Tick sample mode to replay its saved demo output instead")
    if want_live and not spec.get("passive") and not spec.get("dns_only"):
        why = _excluded_address(parsed_target.host, eng["scope"])
        if why:
            refuse(why)
    if want_live and os.path.isfile(target):  # nikto, nxc and dnsx would read their targets from it
        refuse("a file in the console's working folder has the same name as the target, "
               "and some tools would take their targets from that file. Move or rename it")
    if want_live and spec.get("needs_wordlist"):
        if not wordlist:
            raise ValueError(f"{tool} needs a wordlist to run live (or tick sample mode)")
        wordlist = _wordlist(wordlist)
    if want_live and spec.get("needs_creds"):
        if ":" not in (creds or ""):
            raise ValueError(f"{tool} needs credentials to test (user:pass per line), or tick sample mode")
        protocol = protocol or "smb"
        if protocol not in _NXC_PROTOCOLS:
            raise ValueError(f"the protocol must be one of {', '.join(_NXC_PROTOCOLS)}")

    # --- get raw output: live binary, or sample ------------------------
    source, code = "live" if want_live else "sample", 0
    if want_live:  # before the target is touched, in case the console does not live to see the end
        db.add_event(conn, eng["id"], "RUN", f"{tool} (live) on {target} started")
    try:
        if not want_live:
            with open(os.path.join(SAMPLES, spec["sample"]), encoding="utf-8") as f:
                raw = f.read()
        elif tool == "netexec":
            raw, code = _netexec_live(target, creds, protocol, timeout)
        else:
            raw, code = _raw_output(spec, target, wordlist, timeout)
        try:
            parsed = spec["parse"](raw)
        except parsers.BadOutput as exc:
            raise _NoResult(f"exit code {code}, {exc}" if code else str(exc)) from exc
        ignored = ""
        if want_live and tool == "netexec":
            count, parsed = len(parsed), [c for c in parsed if _was_tried(c, creds, target)]
            ignored = f", {count - len(parsed)} ignored: not a login that was tried" if count > len(parsed) else ""
        if code and not parsed:  # not on its own: ssh-audit, testssl and wpscan use it for "found something"
            raise _NoResult(f"exit code {code} and no result")
        with conn.transaction():  # a result that fails halfway leaves nothing behind
            summary = _store(conn, eng["id"], tool, spec["kind"], parsed) + ignored
    except Exception as exc:  # the target may have been touched, so the timeline must say so
        why = (f"timed out after {timeout} s" if isinstance(exc, subprocess.TimeoutExpired)
               else str(exc) if isinstance(exc, _NoResult) else f"no readable result ({type(exc).__name__})")
        db.add_event(conn, eng["id"], "RUN", f"{tool} ({source}) on {target} -> failed: {why}")
        raise ToolFailed(f"{tool} failed: {why}") from exc

    db.add_event(conn, eng["id"], "RUN", f"{tool} ({source}) on {target} -> {summary}")
    return {"tool": tool, "source": source, "summary": summary, "count": len(parsed)}
