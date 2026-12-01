"""Wave D part 2: OpenAPI/arjun/ZAP import + endpoints. Run: python tests/test_webimport.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import parsers  # noqa: E402
import runner  # noqa: E402
import webimport  # noqa: E402

SAMPLES = os.path.join(BACKEND, "samples")
def _s(f): return open(os.path.join(SAMPLES, f), encoding="utf-8").read()


def check():
    # OpenAPI: 4 endpoints; /login unauth (security:[]), others inherit global bearer auth
    eps = parsers.parse_openapi(_s("openapi_sample.json"))
    assert len(eps) == 4, eps
    login = next(e for e in eps if e["path"] == "/login")
    assert login["method"] == "POST" and login["auth"] is False
    assert set(login["params"]) == {"username", "password"}
    assert next(e for e in eps if e["path"] == "/users/{id}" and e["method"] == "DELETE")["auth"] is True

    arj = parsers.parse_arjun(_s("arjun_sample.json"))
    assert len(arj) == 2 and "debug" in next(e for e in arj if "search" in e["path"])["params"]

    zap = parsers.parse_zap(_s("zap_sample.json"))
    assert len(zap) == 3 and zap[0]["severity"] == "high" and zap[0]["host"] == "http://web.acme.test"

    # storage + ingest glue + param merge
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["*.acme.test"])
    r1 = webimport.ingest_openapi(conn, eid, _s("openapi_sample.json"))
    assert r1["endpoints_added"] == 4
    ws = db.get_workspace(conn, eid)
    assert len(ws["endpoints"]) == 4

    # arjun on an existing endpoint path merges params rather than duplicating
    db.upsert_endpoint(conn, eid, {"method": "GET", "path": "/orders", "auth": False,
                                   "params": ["debug"], "source": "arjun"})
    conn.commit()
    orders = next(e for e in db.get_workspace(conn, eid)["endpoints"] if e["path"] == "/orders")
    assert set(orders["params"]) == {"status", "page", "debug"}, orders    # merged, not replaced
    assert len(db.get_workspace(conn, eid)["endpoints"]) == 4              # still 4, no duplicate

    # ZAP import -> findings
    r2 = webimport.ingest_zap(conn, eid, _s("zap_sample.json"))
    assert r2["findings_added"] == 3
    assert any(f["tool"] == "zap" and f["severity"] == "high" for f in db.get_workspace(conn, eid)["findings"])

    # arjun through the runner -> endpoints (scope-gated, kind="endpoints")
    eng = db.get_engagement(conn, eid)
    assert runner.run_tool(conn, eng, "arjun", "http://web.acme.test/search", use_sample=True)["count"] == 2

    print("test_webimport: all passed")


if __name__ == "__main__":
    check()
