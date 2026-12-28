"""Imports are stored completely or not at all, once, and the log says what was agreed.
Run: python tests/test_import_store.py (from backend/)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import app  # noqa: E402
import credimport  # noqa: E402
import db  # noqa: E402
import postex  # noqa: E402
import runner  # noqa: E402
import webimport  # noqa: E402


def _s(name):
    with open(os.path.join(BACKEND, "samples", name), encoding="utf-8") as f:
        return f.read()


def _engagement():
    conn = db.connect(":memory:")
    return conn, db.create_engagement(conn, "e", ["10.10.10.0/24", "*.acme.test"])


def check_all_or_nothing():
    """The second row fails: the first one was left pending, and the next event of any engagement saved it."""
    jobs = ((webimport, webimport.ingest_zap, "zap_sample.json", "add_finding", "findings"),
            (webimport, webimport.ingest_openapi, "openapi_sample.json", "upsert_endpoint", "endpoints"),
            (postex, postex.ingest_msfloot, "msfloot_sample.json", "add_loot", "loot"),
            (credimport, credimport.ingest_secretsdump, "secretsdump_sample.txt", "add_credential", "credentials"),
            (runner, None, "nuclei", "add_finding", "findings"))
    for _, ingest, sample, writer, table in jobs:
        conn, eid = _engagement()
        real, calls = getattr(db, writer), []

        def broken(*a, **k):
            calls.append(1)
            if len(calls) == 2:
                raise RuntimeError("disk full")
            return real(*a, **k)

        setattr(db, writer, broken)
        try:
            if ingest:
                ingest(conn, eid, _s(sample))
            else:
                runner.run_tool(conn, db.get_engagement(conn, eid), sample, "http://web.acme.test", use_sample=True)
            raise AssertionError(f"{sample}: no error")
        except (RuntimeError, runner.ToolFailed):
            pass
        finally:
            setattr(db, writer, real)
        db.add_event(conn, eid, "INFO", "something else")
        assert len(calls) == 2 and db.get_workspace(conn, eid)[table] == [], (sample, db.get_workspace(conn, eid)[table])


def check_the_same_scan_twice():
    """Every repeated run or import added its findings again, so the report counted them twice."""
    conn, eid = _engagement()
    eng = db.get_engagement(conn, eid)
    for _ in range(2):
        for ingest, sample in ((webimport.ingest_zap, "zap_sample.json"), (webimport.ingest_prowler, "prowler_sample.json"),
                               (postex.ingest_linpeas, "linpeas_sample.txt")):
            ingest(conn, eid, _s(sample))
        runner.run_tool(conn, eng, "nuclei", "http://web.acme.test", use_sample=True)
        runner.run_tool(conn, eng, "netexec", "10.10.10.12", use_sample=True)
        n = len(db.get_workspace(conn, eid)["findings"])
        assert n == 3 + 2 + 4 + 3 + 3, n
    assert "3 findings (3 already known)" in " ".join(e["message"] for e in db.get_timeline(conn, eid))
    # the same problem in another place is another finding
    zap = json.loads(_s("zap_sample.json"))
    zap["site"][0]["@name"] = "http://other.acme.test"
    assert webimport.ingest_zap(conn, eid, json.dumps(zap))["findings_added"] == 3


def check_the_scope_is_in_the_log():
    """Only the number of entries was logged, so a scope changed in the database still passed Verify."""
    keep, app.conn = app.conn, db.connect(":memory:")
    try:
        eid = app.new_engagement(app.NewEngagement(name="n", scope=["10.0.0.0/24", "!10.0.0.7"]))["id"]
        assert "10.0.0.0/24, !10.0.0.7" in db.get_timeline(app.conn, eid)[0]["message"]
    finally:
        app.conn = keep


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_import_store: all passed")


if __name__ == "__main__":
    check()
