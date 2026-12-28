"""Parser tests against the saved samples. Run: python tests/test_parsers.py (from backend/)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
from parsers import (  # noqa: E402
    BadOutput, parse_ffuf_json, parse_netexec, parse_nmap_xml, parse_nuclei_jsonl)

SAMPLES = os.path.join(BACKEND, "samples")


def refused(parse, text):
    try:
        out = parse(text)
    except BadOutput:
        return
    raise AssertionError(f"accepted as output: {out}")


def check():
    nmap = parse_nmap_xml(open(os.path.join(SAMPLES, "nmap_sample.xml"), encoding="utf-8").read())
    # 2 up hosts (the 'down' one is dropped)
    assert len(nmap) == 2, nmap
    web = next(h for h in nmap if h["address"] == "10.10.10.5")
    assert web["hostnames"] == ["web.acme.test"]
    # the closed 3306 port is dropped; 22 and 80 remain
    assert {s["port"] for s in web["services"]} == {22, 80}
    ssh = next(s for s in web["services"] if s["port"] == 22)
    assert ssh["service"] == "ssh" and ssh["product"] == "OpenSSH"

    nuclei = parse_nuclei_jsonl(open(os.path.join(SAMPLES, "nuclei_sample.jsonl"), encoding="utf-8").read())
    assert len(nuclei) == 3, nuclei
    # sorted most-severe first
    assert nuclei[0]["severity"] == "critical"
    assert nuclei[0]["template"] == "CVE-2021-41773"
    assert nuclei[-1]["severity"] == "info"

    ffuf = parse_ffuf_json(open(os.path.join(SAMPLES, "ffuf_sample.json"), encoding="utf-8").read())
    assert len(ffuf) == 5, ffuf
    admin = next(f for f in ffuf if f["name"] == "admin")
    assert admin["severity"] == "low" and admin["host"] == "web.acme.test"
    backup = next(f for f in ffuf if f["name"] == "backup")  # 403 -> info, not low
    assert backup["severity"] == "info"
    refused(parse_ffuf_json, "not json")  # a failed tool is not "0 findings"

    import json as _json
    nxc = parse_netexec(open(os.path.join(SAMPLES, "netexec_sample.txt"), encoding="utf-8").read())
    assert len(nxc) == 3, nxc  # alice@DC01, svc-web@DC01, svc-web@WEB01; failed 'bob' dropped
    alice = next(c for c in nxc if c["user"] == "alice")
    assert alice["admin"] is True and alice["domain"] == "acme.test" and alice["host"] == "10.10.10.12"
    assert all(c["valid"] for c in nxc)
    # the password must NOT survive parsing
    assert "Password1" not in _json.dumps(nxc) and "Welcome1" not in _json.dumps(nxc)

    print("test_parsers: all passed")


if __name__ == "__main__":
    check()
