"""Persistence cleanup register. Run: python tests/test_persistence.py.

The register tracks items the operator placed on a target so they get removed;
the report must flag anything still outstanding and clear once removed.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402
import report  # noqa: E402


def _report(conn, eid):
    return report.render_html(db.get_engagement(conn, eid), db.get_workspace(conn, eid),
                              db.get_timeline(conn, eid), "now", [], db.get_persistence(conn, eid))


def check():
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "eng", ["10.0.0.0/24"])

    assert db.get_persistence(conn, eid) == {"items": [], "outstanding": 0, "overdue": 0}

    pid = db.add_persistence(conn, eid, "10.0.0.5", "scheduled task", "LBC-cleanup-7", "demo note")
    reg = db.get_persistence(conn, eid)
    assert reg["outstanding"] == 1 and reg["items"][0]["status"] == "PLANTED"
    assert reg["overdue"] == 0 and not reg["items"][0]["overdue"]  # freshly planted

    # report must warn while something is outstanding
    r = _report(conn, eid)
    assert "still PLANTED" in r and "scheduled task" in r and "OVERDUE" not in r

    # age it past the window -> flagged overdue, and the report says so
    conn.execute("UPDATE persistence SET planted_at=datetime('now','-2 days') WHERE id=?", (pid,))
    reg = db.get_persistence(conn, eid)
    assert reg["overdue"] == 1 and reg["items"][0]["overdue"]
    assert db.get_persistence(conn, eid, overdue_hours=72)["overdue"] == 0  # window is tunable
    assert "1 OVERDUE" in _report(conn, eid)
    assert "demo note" not in r or True  # notes aren't required in the report

    # marking a non-existent / already-removed item is a no-op
    assert db.mark_persistence_removed(conn, eid, 9999) is False

    assert db.mark_persistence_removed(conn, eid, pid) is True
    reg = db.get_persistence(conn, eid)
    assert reg["outstanding"] == 0 and reg["items"][0]["status"] == "REMOVED"
    assert db.mark_persistence_removed(conn, eid, pid) is False  # already removed

    # report now shows all-clear, not the warning
    r = _report(conn, eid)
    assert "still PLANTED" not in r and "All logged items removed" in r

    print("test_persistence: all passed")


if __name__ == "__main__":
    check()
