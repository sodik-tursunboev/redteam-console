"""Wave H: tamper-evident timeline + exports. Run: python tests/test_audit.py."""
import csv
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
import db  # noqa: E402


def check():
    conn = db.connect(":memory:")
    eid = db.create_engagement(conn, "e", ["10.0.0.0/8"])
    for i in range(4):
        db.add_event(conn, eid, "INFO", f"event {i}")

    v = db.verify_timeline(conn, eid)
    assert v["ok"] is True and v["length"] == 4 and len(v["head"]) == 64, v

    # TAMPER: edit a message in place -> chain breaks at that row
    conn.execute("UPDATE events SET message='HACKED' WHERE engagement_id=? AND message='event 1'", (eid,))
    conn.commit()
    bad = db.verify_timeline(conn, eid)
    assert bad["ok"] is False and bad["broken_at"] is not None, bad

    # DELETE: removing a middle event also breaks the chain
    conn2 = db.connect(":memory:")
    eid2 = db.create_engagement(conn2, "e2", ["10.0.0.0/8"])
    for i in range(3):
        db.add_event(conn2, eid2, "INFO", f"e{i}")
    conn2.execute("DELETE FROM events WHERE engagement_id=? AND message='e1'", (eid2,))
    conn2.commit()
    assert db.verify_timeline(conn2, eid2)["ok"] is False

    # a clean engagement verifies, and each new event extends the head
    conn3 = db.connect(":memory:")
    eid3 = db.create_engagement(conn3, "e3", ["10.0.0.0/8"])
    db.add_event(conn3, eid3, "INFO", "a")
    h1 = db.verify_timeline(conn3, eid3)["head"]
    db.add_event(conn3, eid3, "RUN", "b")
    h2 = db.verify_timeline(conn3, eid3)["head"]
    assert h1 != h2 and db.verify_timeline(conn3, eid3)["ok"]

    # CSV export shape (same logic the endpoint uses)
    db.add_finding(conn3, eid3, "nuclei", {"name": "XSS", "severity": "high", "host": "h", "matched_at": "/x"})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "finding", "tool", "host", "detail"])
    for f in db.get_workspace(conn3, eid3)["findings"]:
        w.writerow([f.get("severity"), f.get("name"), f.get("tool"), f.get("host"), f.get("detail")])
    rows = list(csv.reader(io.StringIO(buf.getvalue())))
    assert rows[0] == ["severity", "finding", "tool", "host", "detail"] and rows[1][0] == "high"

    print("test_audit: all passed")


if __name__ == "__main__":
    check()
