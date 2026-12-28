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


def check_a_failed_call_is_not_good_news():
    """A failed /verify was shown as OK, and a failed /persistence as nothing planted."""
    assert "ok:true})" not in PAGE and "NOT CHECKED" in PAGE and "Could not load" in PAGE
    refresh = PAGE[PAGE.index("async function refresh()"):]
    assert "${active}" not in refresh.split("if(!w)return;")[0], "refresh() must ask for one engagement only"
    assert "if(id!==active||turn!==refTurn)return;" in refresh


def check_one_tick_approves_one_run():
    run = PAGE[PAGE.index("async function runTool()"):PAGE.index("async function sendImport")]
    assert run.index('approved:$("approve").checked') < run.index('$("approve").checked=false') < run.index("await api")


def check_the_page_cannot_call_out():
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', PAGE)[1]
    assert "default-src 'none'" in policy and "connect-src 'self'" in policy and "http" not in policy
    assert not re.search(r'<script[^>]+src="(?!/web/vendor/)', PAGE)


def check():
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_web_page: all passed")


if __name__ == "__main__":
    check()
