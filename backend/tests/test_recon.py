"""Wave B recon tools: parsers + runner wiring. Run: python tests/test_recon.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    m = parsers.parse_masscan(_s("masscan_sample.json"))
    assert len(m) == 2 and sum(len(h["services"]) for h in m) == 4, m

    h = parsers.parse_httpx(_s("httpx_sample.jsonl"))
    assert len(h) == 3 and h[0]["name"].startswith("http") and "Nginx" in h[0]["template"], h

    w = parsers.parse_whatweb(_s("whatweb_sample.json"))
    assert len(w) == 1 and "nginx" in (w[0]["template"] or "") and w[0]["host"] == "10.10.10.5", w

    sf = parsers.parse_subfinder(_s("subfinder_sample.txt"))
    assert len(sf) == 5 and all(x["services"] == [] for x in sf), sf

    dx = parsers.parse_dnsx(_s("dnsx_sample.jsonl"))
    assert len(dx) == 3 and dx[0]["hostnames"] == ["www.acme.test"], dx

    gw = parsers.parse_gowitness(_s("gowitness_sample.json"))
    assert len(gw) == 2 and gw[0]["kind"] == "screenshot" and gw[0]["host"] == "web.acme.test", gw

    # runner wiring: masscan -> hosts, gowitness -> loot, subfinder (passive) skips the gate
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.10.10.0/24", "*.acme.test"])
    eng = db.get_engagement(conn, eid)

    runner.run_tool(conn, eng, "masscan", "10.10.10.5", use_sample=True)
    assert len(db.get_workspace(conn, eid)["hosts"]) == 2

    runner.run_tool(conn, eng, "gowitness", "http://web.acme.test", use_sample=True)
    assert len(db.get_workspace(conn, eid)["loot"]) == 2

    # 'acme.test' is NOT in scope, but subfinder is passive OSINT -> runs anyway
    r = runner.run_tool(conn, eng, "subfinder", "acme.test", use_sample=True)
    assert r["count"] == 5, r

    # an active tool on the same out-of-scope target IS still refused
    try:
        runner.run_tool(conn, eng, "masscan", "8.8.8.8", use_sample=True)
        raise AssertionError("active tool not gated")
    except runner.OutOfScope:
        pass

    print("test_recon: all passed")


if __name__ == "__main__":
    check()
