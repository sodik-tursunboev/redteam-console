"""AI pentester: grounded-context build, safety prompt, and the Ollama call
(network stubbed — no model needed). Run: python tests/test_ai.py."""
import os
import sys
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import aipentester as ai  # noqa: E402
import intel  # noqa: E402


def check():
    # the safety boundary must be baked into the system prompt
    low = ai.SYSTEM.lower()
    for must in ("never", "exploit", "payload", "evasion", "password", "scope", "authorised"):
        assert must in low, must

    ws = {
        "hosts": [{"address": "10.10.10.5", "hostnames": ["web01"],
                   "services": [{"port": 445, "proto": "tcp", "service": "microsoft-ds"},
                                {"port": 80, "proto": "tcp", "service": "http"}]}],
        "findings": [{"tool": "nuclei", "name": "Apache path traversal", "severity": "critical", "host": "10.10.10.5"}],
        "credentials": [{"username": "svc-web", "domain": "ACME", "host": "10.10.10.5", "protocol": "smb", "admin": 1}],
        "vulnerabilities": [{"cve": "CVE-2021-41773", "cvss": 9.8, "title": "Apache RCE", "host": "10.10.10.5", "service": "80/tcp"}],
        "endpoints": [],
    }
    nodes = [{"name": "SVC-WEB@ACME.TEST", "ntype": "User", "owned": 1, "high_value": 0},
             {"name": "DOMAIN ADMINS@ACME.TEST", "ntype": "Group", "owned": 0, "high_value": 1}]
    edges = [("SVC-WEB@ACME.TEST", "DOMAIN ADMINS@ACME.TEST", "GenericAll")]
    import attackpaths
    paths = attackpaths.find_paths(edges, ["SVC-WEB@ACME.TEST"], ["DOMAIN ADMINS@ACME.TEST"])
    eng = {"id": 1, "name": "ACME", "scope": ["10.10.10.0/24", "!10.10.10.1"]}
    res = intel.analyze({**ws, "persistence": {"items": [], "overdue": 0}}, edges, paths, nodes, eng["scope"])

    ctx = ai.build_context(eng, res, {**ws, "_paths": paths})
    # the brief is grounded: real engagement facts, scope split, and engine moves
    for needle in ("ACME", "10.10.10.5", "svc-web", "CVE-2021-41773", "Excluded: 10.10.10.1",
                   "Posture: Critical", "NEXT MOVES", "DOMAIN ADMINS"):
        assert needle in ctx, needle
    assert "10.10.10.1" not in ctx.split("Excluded:")[0]  # excluded host only under Excluded

    # ask(): stub the HTTP transport, assert request shape, return a canned answer
    seen = {}
    def fake_post(url, payload, timeout):
        seen["url"] = url; seen["payload"] = payload
        return {"message": {"content": "  Prioritise the CVE-2021-41773 host.  "}}
    out = ai.ask("What next?", ctx, model="qwen2.5:3b", post=fake_post)
    assert out == {"answer": "Prioritise the CVE-2021-41773 host.", "model": "qwen2.5:3b"}
    assert seen["url"].endswith("/api/chat")
    msgs = seen["payload"]["messages"]
    assert msgs[0]["role"] == "system" and msgs[0]["content"] == ai.SYSTEM
    assert "What next?" in msgs[1]["content"] and "ENGAGEMENT EVIDENCE" in msgs[1]["content"]
    assert seen["payload"]["model"] == "qwen2.5:3b" and seen["payload"]["stream"] is False

    # long questions are bounded (prompt-injection / runaway guard)
    big = {}
    def cap_post(url, payload, timeout):
        big["q"] = payload["messages"][1]["content"]; return {"message": {"content": "ok"}}
    ai.ask("A" * 5000, "CTX", post=cap_post)
    assert ("A" * 2000) in big["q"] and ("A" * 2001) not in big["q"]   # question truncated to 2000

    # a model that isn't reachable -> Unavailable, not a 500 stack trace
    def dead_post(url, payload, timeout):
        raise urllib.error.URLError("connection refused")
    try:
        ai.ask("hi", ctx, post=dead_post)
        raise AssertionError("expected Unavailable")
    except ai.Unavailable as exc:
        assert "Ollama" in str(exc)

    # status(): reachable -> lists models; unreachable -> available False, never raises
    def tags_ok(url, timeout=4.0):
        assert url.endswith("/api/tags")
        return {"models": [{"name": "qwen2.5:3b"}, {"name": "gemma2:2b"}]}
    st = ai.status(get=tags_ok)
    assert st["available"] and "qwen2.5:3b" in st["models"] and st["default"]
    def tags_dead(url, timeout=4.0):
        raise urllib.error.URLError("no server")
    assert ai.status(get=tags_dead)["available"] is False

    print("test_ai: all passed")


if __name__ == "__main__":
    check()
