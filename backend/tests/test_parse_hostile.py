"""Hostile and broken tool output must not reach the page as markup, invent results, hide results or
stop the console. Run: python tests/test_parse_hostile.py (from backend/)."""
import json
import os
import sys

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


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_hostile: all passed")


if __name__ == "__main__":
    check()
