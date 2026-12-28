"""Formats the tools write today, where they differ from the bundled samples. Most of these files gave no
finding at all. Run: python tests/test_parse_real_formats.py (from backend/)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import parsers  # noqa: E402


def _short(findings, *keys):
    return [tuple(f[k] for k in keys or ("name", "severity", "host")) for f in findings]


def _fails(parse, value):
    try:
        parse(value if isinstance(value, str) else json.dumps(value))
    except parsers.BadOutput as exc:
        return str(exc)
    raise AssertionError(f"accepted: {value}")


def check_testssl():
    row = {"id": "heartbleed", "ip": "web.acme.test/10.0.0.7", "port": "443", "severity": "CRITICAL", "finding": "VULNERABLE"}
    want = [("VULNERABLE", "critical", "web.acme.test")]
    assert _short(parsers.parse_testssl(json.dumps([row]))) == want
    pretty = {"Invocation": "testssl.sh", "scanResult": [{
        "targetHost": "web.acme.test", "ip": "10.0.0.7", "port": "443", "service": "HTTP",
        "protocols": [{"id": "TLS1_2", "severity": "OK", "finding": "offered"}],
        "vulnerabilities": [{"id": "heartbleed", "severity": "CRITICAL", "finding": "VULNERABLE"}]}], "scanTime": 60}
    assert _short(parsers.parse_testssl(json.dumps(pretty))) == want
    fatal = {"id": "scanProblem", "severity": "FATAL", "finding": "Can't connect to 10.0.0.7:443"}
    assert "Can't connect" in _fails(parsers.parse_testssl, {"scanResult": [fatal]})
    assert "Can't connect" in _fails(parsers.parse_testssl, [fatal])
    _fails(parsers.parse_testssl, {"scanResult": []})


def check_enum4linux():
    out = parsers.parse_enum4linux(json.dumps({
        "target": {"host": "10.0.0.20", "workgroup": ""}, "null_session_possible": True,
        "shares": {"IPC$": {"access": {"mapping": "ok", "listing": "not supported"}},
                   "C$": {"access": {"mapping": "denied", "listing": "n/a"}}, "print$": {"access": {}},
                   "public": {"access": {"mapping": "ok", "listing": "ok"}}}}))
    assert _short(out) == [("SMB null session allowed", "high", "10.0.0.20"),
                           ("SMB share: public [READ]", "medium", "10.0.0.20")], out


def check_gowitness():
    ok = json.dumps({"url": "https://web.acme.test", "file_name": "a.jpeg", "title": "T", "failed": False})
    bad = json.dumps({"url": "https://x.acme.test", "file_name": "", "failed": True, "failed_reason": "timeout"})
    assert _short(parsers.parse_gowitness(f"{ok}\n{bad}\n"), "name", "host") == [("a.jpeg", "web.acme.test")]
    _fails(parsers.parse_gowitness, bad)


def check_wpscan():
    vuln = {"title": "V", "references": {"cve": ["2021-39200"]}}
    out = parsers.parse_wpscan(json.dumps({
        "target_url": "http://blog", "version": {"number": "5", "vulnerabilities": [vuln]},
        "main_theme": {"slug": "neve", "vulnerabilities": [vuln]}, "themes": {"old": {"vulnerabilities": [vuln]}},
        "config_backups": {"http://blog/wp-config.php~": {}}, "vuln_api": {"error": "No WPScan API Token given"}}))
    assert _short(out, "name", "matched_at") == [
        ("WordPress core: V", "CVE-2021-39200"), ("Theme old: V", "CVE-2021-39200"), ("Theme neve: V", "CVE-2021-39200"),
        ("WordPress configuration backup is public", "http://blog/wp-config.php~"),
        ("WordPress versions were not checked for known vulnerabilities", "wpscan had no working API token")], out


def check_prowler_ocsf():
    c = {"status_code": "FAIL", "status": "New", "severity": "Critical", "metadata": {"event_code": "s3_public"},
         "finding_info": {"title": "Bucket is public"}, "resources": [{"uid": "arn:aws:s3:::b", "group": {"name": "s3"}}]}
    out = parsers.parse_prowler(json.dumps([c, {**c, "status": "Suppressed"}, {**c, "status_code": "PASS"},
                                            {**c, "severity": "Informational"}]))
    assert _short(out) == [("Prowler: Bucket is public", "critical", "s3"), ("Prowler: Bucket is public", "info", "s3")]
    assert out[0]["matched_at"] == "arn:aws:s3:::b" and out[0]["template"] == "s3_public"


def check_web_scanners():
    v = {"id": "1", "url": "/admin/", "msg": "admin page"}
    assert _short(parsers.parse_nikto(json.dumps([{"host": "a", "vulnerabilities": [v]}, {"host": "b", "vulnerabilities": [v]}])),
                  "host") == [("a",), ("b",)]
    alert = {"name": "SQLi", "riskdesc": "High (Medium)", "confidence": "2"}
    zap = {"site": {"@name": "http://web", "alerts": [alert, {**alert, "confidence": "0"}]}}
    assert _short(parsers.parse_zap(json.dumps(zap))) == [("SQLi", "high", "http://web")]
    out = parsers.parse_dalfox("\n".join(json.dumps({"type": t, "poc": "http://w/?q=1", "message_str": "m"}) for t in "VRG"))
    assert [f["name"] for f in out] == ["XSS: m", "Possible XSS, not verified: m", "Possible XSS, not verified: m"]
    api = {"security": [{"key": []}], "paths": {"/a/{id}": {
        "parameters": [{"name": "id", "in": "path"}], "get": {"security": [{}, {"key": []}]}, "put": {}}}}
    assert _short(parsers.parse_openapi(json.dumps(api)), "method", "auth", "params") == [
        ("GET", False, ["id"]), ("PUT", True, ["id"])]


def check_the_rest():
    ports = [{"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
             {"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp", "service": {"name": "http", "banner": "x"}}]}]
    assert len(parsers.parse_masscan(json.dumps(ports))[0]["services"]) == 1
    trivy = {"Results": [
        {"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS002", "Title": "root user", "Severity": "HIGH", "Status": "FAIL"},
                                                       {"ID": "DS001", "Title": "fine", "Severity": "HIGH", "Status": "PASS"}]},
        {"Target": "/app/.env", "Secrets": [{"RuleID": "aws-key", "Title": "AWS key", "Severity": "CRITICAL", "Match": "K=AKIA9"}]}]}
    out = parsers.parse_trivy(json.dumps(trivy))
    assert _short(out, "cve", "cvss", "host") == [("DS002", 7.5, "Dockerfile"), ("aws-key", 9.8, "/app/.env")]
    assert "AKIA9" not in json.dumps(out)
    out = parsers.parse_sliver_sessions('[{"ID": "a", "Hostname": "W", "Username": "u", "IsDead": true}]')
    assert out[0]["name"] == "Ended C2 session: u@W"
    out = parsers.parse_pingcastle("<HealthcheckData><DomainFQDN>acme.test</DomainFQDN><RiskRules><HealthcheckRiskRule>"
                                   "<Points>30</Points><RiskId>A-1</RiskId></HealthcheckRiskRule></RiskRules></HealthcheckData>")
    assert _short(out) == [("PingCastle: A-1", "high", "acme.test")]


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_parse_real_formats: all passed")


if __name__ == "__main__":
    check()
