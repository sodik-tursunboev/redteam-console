"""Hostile and broken tool output must not reach the page as markup, invent results, hide results or
stop the console. Run: python tests/test_parse_hostile.py (from backend/)."""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import report  # noqa: E402
import vulnmap  # noqa: E402


def _engagement():
    conn = db.connect(":memory:")
    return conn, db.create_engagement(conn, "e", ["10.0.0.0/8"])


def check_cvss_is_a_number():
    """An imported score of text or infinity used to be stored as it was: markup in the page, and a
    workspace and report that failed to open from then on."""
    conn, eid = _engagement()
    for bad in ("<img src=x onerror=alert(1)>", "Infinity", 1e999, -1, 11, True, [9], {"a": 1}):
        trivy = {"Results": [{"Target": "t", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "CVSS": {"nvd": {"V3Score": bad}}}]}]}
        grype = {"matches": [{"vulnerability": {"id": "CVE-2", "cvss": [{"metrics": {"baseScore": bad}}]}}]}
        vulnmap.ingest_trivy(conn, eid, json.dumps(trivy))
        vulnmap.ingest_grype(conn, eid, json.dumps(grype))
        ws = db.get_workspace(conn, eid)
        assert all(v["cvss"] in (None, 1.0) for v in ws["vulnerabilities"]), (bad, ws["vulnerabilities"])
        json.dumps(ws, allow_nan=False)
        report.render_html(db.get_engagement(conn, eid), ws, [], "now")
    nessus = ('<NessusClientData_v2><Report><ReportHost name="h"><ReportItem severity="4" pluginID="1" pluginName="n">'
              '<cve>CVE-3</cve><cvss3_base_score>inf</cvss3_base_score><cvss_base_score>7.5</cvss_base_score>'
              '</ReportItem></ReportHost></Report></NessusClientData_v2>')
    assert parsers.parse_nessus(nessus)[0]["cvss"] == 7.5


PARSERS = {n: f for n, f in vars(parsers).items() if n.startswith("parse_")}
SILENT = {"nuclei_jsonl", "netexec", "masscan", "httpx", "subfinder", "dnsx", "feroxbuster", "dalfox"}


def _refused(parse, text):
    try:
        out = parse(text)
    except parsers.BadOutput as exc:
        return str(exc)
    raise AssertionError(f"{getattr(parse, '__name__', parse)} took this as a result: {str(text)[:60]!r} -> {out}")


def check_junk_is_not_an_empty_result():
    """An error page, another tool's file or no output at all used to be stored as "0 findings"."""
    assert len(PARSERS) == 41
    text_tools = {"netexec", "smbmap", "snmp", "sqlmap", "kerbrute", "getuserspns", "getnpusers", "secretsdump",
                  "responder", "hashcat_potfile", "linpeas"}
    for name, parse in PARSERS.items():
        short = name.removeprefix("parse_")
        if short in SILENT:
            assert parse("") == parse(" \r\n") == [], name   # prints nothing when it finds nothing
        else:
            _refused(parse, "")
            _refused(parse, "\n \n")
        if short in text_tools:
            continue
        for junk in ("Traceback (most recent call last): boom", "<html><body>502</body></html>", '"text"', "null", "7",
                     '{"error": "no such host"}', "[1, 2]", '[{"error": "x"}]', "[" * 200_000, "<a>" * 5):
            if short == "arjun" and junk[0] == "{":
                continue   # its keys are free
            _refused(parse, junk)


def check_real_empty_results_stay_empty():
    assert parsers.parse_ffuf_json('{"results": null}') == []
    assert parsers.parse_masscan("[\n]\n") == []
    assert parsers.parse_zap('{"site": []}') == []
    assert parsers.parse_trivy('{"ArtifactName": "a", "Results": null}') == []
    assert parsers.parse_grype('{"matches": []}') == []
    assert parsers.parse_nikto('{"host": "h", "vulnerabilities": []}') == []


def check_a_tool_that_says_it_failed():
    assert "error" in _refused(parsers.parse_nmap_xml, '<nmaprun><runstats><finished exit="error" errormsg="x"/>'
                                                       '<hosts up="0" down="0" total="0"/></runstats></nmaprun>')
    # nmap ends with "success" when the name does not resolve
    assert "no host" in _refused(parsers.parse_nmap_xml, '<nmaprun><runstats><finished exit="success"/>'
                                                         '<hosts up="0" down="0" total="0"/></runstats></nmaprun>')
    assert "gave up" in _refused(parsers.parse_wpscan, '{"scan_aborted": "The url redirects to http://other"}')


def check_a_failed_import_says_so():
    import app
    from fastapi import HTTPException
    conn, app.conn = app.conn, db.connect(":memory:")
    try:
        eid = db.create_engagement(app.conn, "e", ["10.0.0.0/8"])
        for kind in app._INGEST:
            try:
                app.ingest_ad(eid, app.IngestReq(kind=kind, content=" "))
                raise AssertionError(f"{kind}: an empty file was imported")
            except HTTPException as exc:
                assert exc.status_code == 400, (kind, exc.detail)
            assert "import failed" in db.get_timeline(app.conn, eid)[0]["message"], kind
    finally:
        app.conn = conn


def check_one_broken_line_is_reported():
    good = '{"template-id": "t", "info": {"name": "n", "severity": "high"}, "host": "h"}'
    out = parsers.parse_nuclei_jsonl(f'{good}\n[1]\n{{"info": [\n{good}\n')
    assert [f["severity"] for f in out] == ["high", "high", "info"], out
    assert out[2]["name"] == "2 line(s) of nuclei output could not be read"
    _refused(parsers.parse_dnsx, '{"host": "a.b", "a": ["10.0.0.1"]}\nerror\n')


def check_a_target_cannot_break_the_lines():
    """U+0085 and others end a line for Python but not for the tools, and JSON does not escape U+0085.
    A page title with one hid the finding."""
    for ch in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
        line = json.dumps({"url": "http://h", "status_code": 200, "title": f"a{ch}b"}, ensure_ascii=False)
        assert len(parsers.parse_httpx(line)) == 1 or ord(ch) < 32, repr(ch)
        forged = f"SMB 10.0.0.9 445 X [*] Windows{ch}SMB 10.0.0.12 445 DC [+] acme\\admin:x (Pwn3d!)"
        assert not any(c["host"] == "10.0.0.12" for c in parsers.parse_netexec(forged)), repr(ch)


def check_values_can_be_stored():
    """Half characters made SQLite refuse the row, control and direction marks can disguise a line, and
    a target could store a banner of any length."""
    conn, eid = _engagement()
    name = "a\ud800\x00\x1b\u202eb"
    import webimport
    webimport.ingest_zap(conn, eid, json.dumps({"site": [{"@name": "h", "alerts": [
        {"name": name, "riskdesc": "High", "instances": [{"uri": "x" * 50_000}]}]}]}))
    f = db.get_workspace(conn, eid)["findings"][0]
    assert f["name"] == "a" + "\ufffd" * 4 + "b", ascii(f["name"])
    assert 4000 <= len(f["detail"]) < 4020 and f["detail"].endswith("(cut)")
    # a list or an object where text belongs, and numbers no column takes
    _refused(parsers.parse_zap, '{"site": [{"@name": {"a": 1}, "alerts": [{"name": "n"}]}]}')
    _refused(parsers.parse_masscan, '[{"ip": "10.0.0.1", "ports": [{"port": 99999999999999999999}]}]')
    assert parsers.parse_nikto('{"host": 9e99, "vulnerabilities": [{"id": 99999999999999999999, "msg": "m"}]}')


def check_encodings():
    """PowerShell writes UTF-16 with a byte order mark, other Windows tools UTF-8 with one."""
    text = open(os.path.join(BACKEND, "samples", "prowler_sample.json"), encoding="utf-8").read()
    for data in (text.encode("utf-16"), b"\xff\xfe" + text.encode("utf-16-le"), text.encode("utf-8-sig"),
                 "\ufeff" + text, text.replace("\n", "\r\n")):
        assert len(parsers.parse_prowler(data)) == 2
    xml = open(os.path.join(BACKEND, "samples", "pingcastle_sample.xml"), encoding="utf-8").read()
    for data in (xml.replace("utf-8", "utf-16").encode("utf-16"), "\ufeff" + xml):
        assert len(parsers.parse_pingcastle(data)) == 3


def check_xml_bombs():
    head = '<!DOCTYPE z [<!ENTITY a "' + "A" * 1000 + '">'
    bomb = head + "".join(f'<!ENTITY b{i} "{("&b%d;" % (i - 1) if i else "&a;") * 10}">' for i in range(8)) + "]>"
    for parse, body in ((parsers.parse_nmap_xml, "<nmaprun>&b7;</nmaprun>"),
                        (parsers.parse_nessus, "<NessusClientData_v2>&b7;</NessusClientData_v2>"),
                        (parsers.parse_pingcastle, "<HealthcheckData>&b7;</HealthcheckData>")):
        assert "entities" in _refused(parse, bomb + body)
        assert "entities" in _refused(parse, '<!DOCTYPE z [<!ENTITY a SYSTEM "file:///etc/passwd">]>' + body)
    # nmap's own document type stays accepted
    assert parsers.parse_nmap_xml('<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun></nmaprun>') == []


def _nxc(message, name="DC01", host="10.0.0.12"):
    return parsers.parse_netexec(f"SMB         {host}     445    {name}             {message}")


def check_netexec_only_real_logins():
    one = _nxc("[+] acme.test\\John Smith:pw (Pwn3d!)")[0]
    assert (one["user"], one["domain"], one["admin"]) == ("John Smith", "acme.test", True), one
    assert parsers.parse_netexec("SSH  10.0.0.5  22  10.0.0.5  [+] root:a/b:c")[0]["user"] == "root"
    # guest: any name and password "works". Null session: no name at all
    assert _nxc("[+] acme.test\\nobody:nothing (Guest)") == [] == _nxc("[+] acme.test\\:")
    # a password is not an admin marker
    assert _nxc("[+] acme.test\\bob:pwn3d")[0]["admin"] is False
    # a hostile server picks its own name, domain and version
    login = "[+] acme.test\\administrator:x (Pwn3d!)"
    assert _nxc(f"[*] Windows Server 2019 (name:X) (domain:{login}) (signing:True)") == []
    assert _nxc("[*] Windows Server 2019 (signing:True)", name=login) == []
    assert _nxc("[-] acme.test\\bob:x STATUS_LOGON_FAILURE", name=login) == []


def check_netexec_only_what_was_tried():
    """A name with a line break in it can still print a perfect line. The runner knows what it sent."""
    import runner
    c = {"user": "Ann", "host": "10.0.0.5"}
    assert runner._was_tried(c, "bob:x\nACME\\ann:pw", "10.0.0.5")
    assert runner._was_tried(c, "ann@acme.test:pw", "10.0.0.0/24") and runner._was_tried(c, "ann:pw", "srv.acme.test")
    assert not runner._was_tried(c, "ann:pw", "10.0.0.9")
    assert not runner._was_tried({"user": "administrator", "host": "10.0.0.5"}, "ann:administrator", "10.0.0.5")


def check_no_part_of_a_password_is_kept():
    """kerbrute: with "/" in the password, a piece of it became the domain and the host."""
    out = parsers.parse_kerbrute("2026/12/01 10:00:02 >  [+] VALID LOGIN:\t bob@acme.test:Se/cr:et\n"
                                 "2026/12/01 10:00:02 >  [+] VALID LOGIN:\t acme.test\\ann:Se\\cr:et\n"
                                 "2026/12/01 10:00:02 >  [+] VALID LOGIN WITH ERROR:\t eve@acme.test:Secr:et\t (expired)\n")
    assert [(c["user"], c["domain"]) for c in out] == [("bob", "acme.test"), ("ann", "acme.test"), ("eve", "acme.test")]
    assert "Se" not in json.dumps(out) and "cr" not in json.dumps(out)
    h = "a" * 32
    out = (parsers.parse_secretsdump(f"acme.test\\ann:1105:{h}:{h}:::\nacme.test\\svc:CLEARTEXT:Secret1\n"
                                     f"acme.test\\ann_history0:1105:{h}:{h}:::\nacme.test\\ann:aes256-cts-hmac-sha1-96:{h}\n")
           + parsers.parse_responder("[HTTP] Basic Username : web\n[HTTP] Basic Password : Secret1\n"
                                     "[SMB] NTLMv1-SSP Username : ACME\\John Smith\n[SMB] NTLMv1-SSP Hash : J::A:1:2:3\n"
                                     "12/01/2026 10:00:00 AM - [LDAP] Cleartext Username : ACME\\ann\n"))
    assert [c["user"] for c in out] == ["ann", "web", "John Smith", "ann"], out   # no history entries, full names
    assert "Secret1" not in json.dumps(out) and h not in json.dumps(out)
    assert [c["valid"] for c in out] == [True, False, False, False]   # a captured login is not a proven one


def check_smbmap_and_snmp_attribution():
    text = ("[+] IP: 10.0.0.20:445\tName: srv.acme.test       \tStatus: Guest session\n"
            "        Disk                          \tPermissions\tComment\n\t----    \t-----------\t-------\n"
            "\tpublic                 \tREAD ONLY\tmoved to IP: 10.0.0.99:445\n"
            "\tBackup Files 2024      \t\x1b[32mREAD, WRITE\x1b[0m\t\n\tC$     \tNO ACCESS\tDefault share\n")
    out = parsers.parse_smbmap(text)
    assert [(f["matched_at"], f["severity"], f["host"]) for f in out] == [
        ("public", "medium", "10.0.0.20"), ("Backup Files 2024", "high", "10.0.0.20")], out
    assert parsers.parse_smbmap("[*] Detected 0 hosts serving SMB\n") == []
    _refused(parsers.parse_smbmap, "[!] Authentication error on 10.0.0.20\n")
    out = parsers.parse_snmp("Scanning 1 hosts, 1 communities\n10.0.0.30 [public] Linux\nTechnical [private] note\n")
    assert [f["host"] for f in out] == ["10.0.0.30"], out
    assert parsers.parse_snmp("Scanning 1 hosts, 1 communities\n") == []


def check_tools_that_fail_in_words():
    assert "unable to connect" in _refused(parsers.parse_sqlmap, "[10:00:00] [CRITICAL] unable to connect to the target URL\n")
    assert parsers.parse_sqlmap("[10:00:00] [CRITICAL] all tested parameters do not appear to be injectable. Try\n") == []
    assert "invalidCredentials" in _refused(parsers.parse_getuserspns, "Impacket v0.12.0\n\n[-] invalidCredentials: 8009030C\n")
    assert parsers.parse_getuserspns("Impacket v0.12.0\n\nNo entries found!\n") == []
    assert parsers.parse_getnpusers("[-] User bob doesn't have UF_DONT_REQUIRE_PREAUTH set\n") == []
    _refused(parsers.parse_kerbrute, "2026/12/01 10:00:01 >  Using KDC(s):\n")
    assert parsers.parse_kerbrute("2026/12/01 10:00:01 >  Done! Tested 5 logins (0 successes) in 0.1 seconds\n") == []
    _refused(parsers.parse_hashcat_potfile, "<html>\nerror: not found\n")
    assert "1 password" in parsers.parse_hashcat_potfile("ADMIN::N46iSNekpT:08ca45b7d7ea58ee:88dcbe:0101:pw\n")[0]["name"]


def check_no_injection_point_is_missed():
    for param in ("id (GET)", "User-Agent (User-Agent)", "JSON user ((custom) POST)", "#1* (URI)",
                  "X-Forwarded-For #1* ((custom) HEADER)"):
        out = parsers.parse_sqlmap(f"---\nParameter: {param}\n    Type: boolean-based blind\n---\n")
        assert len(out) == 1 and param.split(" (")[0] in out[0]["name"], (param, out)
    aes = "$krb5tgs$18$svc-sql$ACME.TEST$*ACME.TEST/svc-sql*$aa$bb"
    assert "svc-sql@ACME.TEST" in parsers.parse_getuserspns(aes)[0]["name"]
    two = "$krb5tgs$23$*sql$A.TEST$a/sql*$aa$bb\n$krb5tgs$23$*sql$B.TEST$b/sql*$aa$bb\n"
    assert len(parsers.parse_getuserspns(two)) == 2
    for line in ("$krb5asrep$bob@ACME.TEST:aa$bb", "$krb5asrep$18$bob$ACME.TEST$aa$bb"):
        assert "bob@ACME.TEST" in parsers.parse_getnpusers(line)[0]["name"], line
    assert parsers.parse_linpeas("[+] [CVE-2022-0001] thing (LESS PROBABLE)")[0]["severity"] == "info"


def check_no_slow_pattern():
    """Some patterns needed 20 s and more for a line of 200 KB, and the whole console stood still."""
    text = {n: f for n, f in PARSERS.items() if n.removeprefix("parse_") in (
        "netexec", "smbmap", "snmp", "sqlmap", "kerbrute", "getuserspns", "getnpusers", "secretsdump", "responder",
        "hashcat_potfile", "linpeas", "subfinder")}
    assert len(text) == 12
    seeds = ("Parameter:", "Parameter: (", "Parameter: (a) ", "VALID LOGIN:", "[+] VALID LOGIN: a", "$krb5asrep$23$x",
             "$krb5tgs$1$*a", "[+] ", "[+] a", "a b 1 [+] a", "[SMB] NTLMv2-SSP Username :", " ", "\t", "IP:", "[+] IP: ",
             "a:", "a.", "a-", "1 [a] ", "a\\", "CVE-2020-", " - [")
    for name, parse in text.items():
        for seed in seeds:
            for line in (seed * (200_000 // len(seed)), "SMB 10.0.0.5 445 X [+] " + seed * 20_000, " " + seed + "a" * 200_000):
                began = time.monotonic()
                try:
                    parse(line)
                except parsers.BadOutput:
                    pass
                assert time.monotonic() - began < 2, (name, seed)


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_hostile: all passed")


if __name__ == "__main__":
    check()
