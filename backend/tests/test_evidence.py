"""Evidence integrity: loot sha256 is validated at the API boundary and lands in the report.
Run: python tests/test_evidence.py."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path.insert(0, BACKEND)
os.environ["RTC_DB"] = ":memory:"   # importing app opens its DB; keep it off disk
import app  # noqa: E402
import db  # noqa: E402
import report  # noqa: E402
from fastapi import HTTPException  # noqa: E402

GOOD = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"  # sha256("")


def check():
    # normalizer: blank -> None, valid -> lowercase, anything else rejected
    assert app.norm_sha256(None) is None and app.norm_sha256("  ") is None
    assert app.norm_sha256(f"  {GOOD} ") == GOOD.lower()
    for bad in ("abc", GOOD[:-1], GOOD + "0", "g" * 64, GOOD[:-1] + " "):
        try:
            app.norm_sha256(bad)
            raise AssertionError(f"accepted bad digest: {bad!r}")
        except ValueError:
            pass

    eid = db.create_engagement(app.conn, "e", ["10.0.0.0/24"])

    # endpoint rejects a malformed hash with 400 and stores nothing
    try:
        app.log_loot(eid, app.LootReq(name="dump.bin", sha256="not-a-hash"))
        raise AssertionError("malformed sha256 was stored")
    except HTTPException as exc:
        assert exc.status_code == 400
    assert db.get_workspace(app.conn, eid)["loot"] == []

    # valid hash is stored normalized and shows in the report
    ws = app.log_loot(eid, app.LootReq(name="dump.bin", host="10.0.0.5", kind="file", sha256=GOOD))
    assert ws["loot"][0]["sha256"] == GOOD.lower()
    html = report.render_html(db.get_engagement(app.conn, eid), ws, [], "now")
    assert GOOD.lower() in html

    # hash stays optional
    ws = app.log_loot(eid, app.LootReq(name="screenshot.png"))
    assert any(l["name"] == "screenshot.png" and l["sha256"] is None for l in ws["loot"])

    print("test_evidence: all passed")


if __name__ == "__main__":
    check()
