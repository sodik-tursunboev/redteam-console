"""Workspace store: audit chain under load, tampering, atomic imports, isolation.
Run: python tests/test_state.py."""
import json
import os
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import adgraph  # noqa: E402
import db  # noqa: E402
import vulnmap  # noqa: E402


def _new(scope=("10.0.0.0/8",), path=":memory:"):
    conn = db.connect(path)
    return conn, db.create_engagement(conn, "e", list(scope))


def check_chain_race():
    """Runs that finish at the same moment must not break the chain by themselves."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "w.db")
        conn, eid = _new(path=path)
        ts = [threading.Thread(target=lambda: [db.add_event(conn, eid, "RUN", str(i)) for i in range(15)])
              for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        v = db.verify_timeline(conn, eid)
        assert v["ok"] and v["length"] == 120, v

        # the same with two console processes on one file
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import db; c = db.connect(sys.argv[2]); "
                "[db.add_event(c, int(sys.argv[3]), 'RUN', str(i)) for i in range(40)]")
        ps = [subprocess.Popen([sys.executable, "-c", code, BACKEND, path, str(eid)]) for _ in range(2)]
        assert [p.wait(120) for p in ps] == [0, 0]
        v = db.verify_timeline(conn, eid)
        conn.close()
        assert v["ok"] and v["length"] == 200, v


def check_transaction():
    conn, eid = _new()
    try:
        with conn.transaction():
            db.add_loot(conn, eid, "half", None, None, None, None)  # commits by itself outside a block
            raise KeyError
    except KeyError:
        pass
    assert db.get_workspace(conn, eid)["loot"] == [] and not conn.in_transaction
    assert db.mark_persistence_removed(conn, eid, 999) is False
    assert not conn.in_transaction, "a request that changes nothing must not keep the file locked"


def check_failed_import():
    """An import that fails halfway leaves nothing, now or with the next write."""
    conn, eid = _new()
    trivy = {"Results": [{"Target": "img", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "HIGH", "Title": "ok"},
        {"VulnerabilityID": "CVE-2", "PkgName": "b", "Severity": "HIGH", "Title": "ok"}]}]}
    certipy = {"Certificate Templates": [
        {"Template Name": "T", "Enrollment Rights": ["ACME.TEST\\X"], "Vulnerabilities": {"ESC1": "ok"}},
        {"Template Name": "U", "Enrollment Rights": ["ACME.TEST\\X"], "Vulnerabilities": {"ESC1": "ok"}}]}
    real = db.add_finding, db.add_vulnerability

    def second_fails(fn):
        calls = []

        def run(*a):
            calls.append(1)
            if len(calls) == 2:
                raise ValueError("bad row")
            return fn(*a)
        return run

    for ingest, export in ((vulnmap.ingest_trivy, trivy), (adgraph.ingest_certipy, certipy)):
        db.add_finding, db.add_vulnerability = map(second_fails, real)
        try:
            ingest(conn, eid, json.dumps(export))
            raise AssertionError("the import should have failed")
        except ValueError:
            pass
        finally:
            db.add_finding, db.add_vulnerability = real
        db.add_event(conn, eid, "INFO", "something else")
        ws = db.get_workspace(conn, eid)
        assert ws["vulnerabilities"] == [] == ws["findings"] and db.get_graph_edges(conn, eid) == [], ws


def check_tampering():
    def fresh():
        conn, eid = _new()
        for i in range(5):
            db.add_event(conn, eid, "RUN", f"run {i}")
        assert db.verify_timeline(conn, eid)["ok"]
        return conn, eid

    for sql in ("DELETE FROM events WHERE id > 3",                   # the end cut off
                "DELETE FROM events",                                # everything gone
                "DELETE FROM events WHERE id = 1",                   # the start
                "UPDATE events SET id = -id",                    # order reversed
                "UPDATE events SET kind='INFO' WHERE id=2",
                "UPDATE events SET created_at='2020-01-01 00:00:00' WHERE id=5",
                "UPDATE events SET message=x'ff00' WHERE id=2",      # content that cannot be read
                "UPDATE events SET message=CAST(x'ff00' AS TEXT) WHERE id=2",
                "UPDATE events SET hash=NULL WHERE id=5",
                "INSERT INTO events(engagement_id, kind, message) VALUES (1, 'RUN', 'x')"):
        conn, eid = fresh()
        conn.execute(sql)
        conn.commit()
        v = db.verify_timeline(conn, eid)
        assert v["ok"] is False and v["broken_at"] is not None, (sql, v)
        db.add_event(conn, eid, "INFO", "business as usual")         # going on must not hide it
        assert db.verify_timeline(conn, eid)["ok"] is False, sql

    # fields cannot be shifted into each other
    assert db._event_hash("", 1, "RUN", "a,b", "c") != db._event_hash("", 1, "RUN", "a", "b,c")
    assert db._event_hash("", 1, "RUN", 'a","b', "c") != db._event_hash("", 1, "RUN", "a", 'b","c')


def check_old_files():
    """Files from older versions open, keep their events and take new ones."""
    with tempfile.TemporaryDirectory() as d:
        for hashed in (True, False):
            path = os.path.join(d, f"{hashed}.db")
            conn, eid = _new(path=path)
            for i in range(3):
                db.add_event(conn, eid, "RUN", f"run {i}")
            conn.execute("ALTER TABLE engagements DROP COLUMN audit_head")
            if not hashed:
                conn.execute("ALTER TABLE events DROP COLUMN prev_hash")
                conn.execute("ALTER TABLE events DROP COLUMN hash")
            conn.commit()
            conn.close()
            conn = db.connect(path)
            v = db.verify_timeline(conn, eid)
            assert v["ok"] and v["length"] == (3 if hashed else 4), v
            assert hashed or "without a hash" in db.get_timeline(conn, eid)[0]["message"]
            db.add_event(conn, eid, "RUN", "new")
            assert db.verify_timeline(conn, eid)["ok"]
            conn.execute("DELETE FROM events WHERE message='new'")
            conn.commit()
            assert not db.verify_timeline(conn, eid)["ok"]
            conn.close()
            conn = db.connect(path)                                  # opening it again repairs nothing
            assert not db.verify_timeline(conn, eid)["ok"]
            conn.close()


def check_file_mode():
    if os.name != "posix":
        return
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "w.db")
        old = os.umask(0o022)
        try:
            conn, eid = _new(path=path)
            assert os.stat(path).st_mode & 0o777 == 0o600
            conn.close()
            os.chmod(path, 0o644)                                    # a file made by an older version
            conn = db.connect(path)
            assert os.stat(path).st_mode & 0o777 == 0o600
            conn.execute("DELETE FROM loot")                         # opens the journal
            assert all(os.stat(os.path.join(d, f)).st_mode & 0o077 == 0 for f in os.listdir(d)), os.listdir(d)
            conn.close()
        finally:
            os.umask(old)


if __name__ == "__main__":
    check_chain_race()
    check_transaction()
    check_failed_import()
    check_tampering()
    check_old_files()
    check_file_mode()
    print("test_state: all passed")
