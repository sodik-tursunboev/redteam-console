"""Workspace store: audit chain under load, tampering, atomic imports, isolation.
Run: python tests/test_state.py."""
import os
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402


def _new(scope=("10.0.0.0/8",), path=":memory:"):
    conn = db.connect(path)
    return conn, db.create_engagement(conn, "e", list(scope))


def check_chain_race():
    """Runs that finish at the same moment must not break the chain by themselves."""
    conn, eid = _new()
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        ts = [threading.Thread(target=lambda: [db.add_event(conn, eid, "RUN", str(i)) for i in range(60)])
              for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    finally:
        sys.setswitchinterval(old)
    v = db.verify_timeline(conn, eid)
    assert v["ok"] and v["length"] == 480, v

    # the same with two console processes on one file
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "w.db")
        conn, eid = _new(path=path)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import db; c = db.connect(sys.argv[2]); "
                "[db.add_event(c, int(sys.argv[3]), 'RUN', str(i)) for i in range(40)]")
        ps = [subprocess.Popen([sys.executable, "-c", code, BACKEND, path, str(eid)]) for _ in range(2)]
        assert [p.wait(120) for p in ps] == [0, 0]
        v = db.verify_timeline(conn, eid)
        conn.close()
        assert v["ok"] and v["length"] == 80, v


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


if __name__ == "__main__":
    check_chain_race()
    check_transaction()
    print("test_state: all passed")
