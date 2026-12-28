"""Parallel requests share one connection, and each must get its own rows.
Run: python tests/test_db_threads.py (from backend/)."""
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import db  # noqa: E402


def check():
    """The scope gate reads the engagement this way: it got no row, or the scope of another engagement."""
    conn = db.connect(":memory:")
    ids = [db.create_engagement(conn, f"e{i}", [f"10.0.{i}.0/24"]) for i in range(8)]
    wrong = []

    def read(i):
        for _ in range(1500):
            try:
                e = db.get_engagement(conn, ids[i])
                if not e or (e["id"], e["scope"]) != (ids[i], [f"10.0.{i}.0/24"]):
                    wrong.append((i, e))
            except Exception as exc:
                wrong.append((i, repr(exc)))

    threads = [threading.Thread(target=read, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not wrong, f"{len(wrong)} of 12000 reads were wrong, for example {wrong[0]}"
    print("test_db_threads: all passed")


if __name__ == "__main__":
    check()
