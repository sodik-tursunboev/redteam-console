"""Static checks on web/index.html, for rules a browser run proved once.
Run: python tests/test_web_page.py (from backend/)."""
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = open(os.path.join(HERE, "..", "..", "web", "index.html"), encoding="utf-8").read()

# Fields that come from tool output, imports or the operator. Each is text to the page, also the ones
# that should be numbers: SQLite keeps whatever it is given.
FIELDS = ("name host detail tool template severity cvss max_cvss title service cve port proto kind notes "
          "sha256 address username domain protocol product version method path source mechanism identifier "
          "message created_at rationale action tactic id label ntype posture top_driver").split()
# database ids used in handlers, and one line that is written with textContent
SAFE = {"e.id", "it.id", "g.posture"}


def check_fields_are_escaped():
    raw = [m for m in re.findall(r"\$\{\s*(\w+\.(\w+))\s*(?:\}|\|\||\?\?)", PAGE)
           if m[1] in FIELDS and m[0] not in SAFE]
    assert not raw, f"put into the page without esc(): {raw}"
    assert "\"'\":'&#39;'" in PAGE, "esc() must also cover the single quote"


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_web_page: all passed")


if __name__ == "__main__":
    check()
