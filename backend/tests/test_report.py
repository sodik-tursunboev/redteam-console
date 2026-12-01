"""Report renderer tests. Run: python tests/test_report.py (from backend/)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
from report import render_html  # noqa: E402


def check():
    eng = {"id": 7, "name": "ACME lab", "scope": ["10.10.10.0/24"]}
    ws = {
        "hosts": [{"address": "10.10.10.5", "hostnames": ["web.acme.test"],
                   "services": [{"port": 80, "proto": "tcp", "service": "http",
                                 "product": "nginx", "version": "1.18.0"}]}],
        "findings": [
            {"tool": "nuclei", "name": "Path Traversal", "severity": "critical",
             "host": "web.acme.test", "detail": "http://web.acme.test/x", "template": "CVE"},
            # a hostile value that MUST be escaped, not rendered as markup
            {"tool": "ffuf", "name": "<script>alert(1)</script>", "severity": "info",
             "host": "web.acme.test", "detail": "/x", "template": "200"},
        ],
    }
    tl = [{"kind": "RUN", "message": "nmap on 10.10.10.5", "created_at": "2026-11-27 10:00"}]

    html = render_html(eng, ws, tl, "2026-11-27 10:05")

    assert "ACME lab" in html
    assert "10.10.10.5" in html and "nginx" in html
    assert "Path Traversal" in html
    assert "1 critical" in html  # severity summary chip
    # escaping: the raw tag must NOT appear; its escaped form must
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html

    print("test_report: all passed")


if __name__ == "__main__":
    check()
