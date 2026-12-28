"""How the runner starts tools and what it believes afterwards. Run: python tests/test_exec_runner.py
(from backend/). No real tool is started: every process here is this Python with a one-line script."""
import os
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import db  # noqa: E402
import runner  # noqa: E402

SCOPE = ["10.0.0.0/24", "*.acme.test", "acme.test"]


class Lab:
    """A workspace in which every tool is installed and is replaced by `script`, run by this Python.

    argv[1:] of the script is the command line the tool would have got."""

    def __init__(self, script="pass", installed=True):
        self.conn = db.connect(":memory:")
        self.eng = db.get_engagement(self.conn, db.create_engagement(self.conn, "lab", SCOPE))
        self.script, self.installed, self.argv = script, installed, None

    def __enter__(self):
        self.real = runner.shutil, runner.subprocess, runner._addresses
        lab = self

        class Popen(subprocess.Popen):
            def __init__(self, argv, **kw):
                lab.argv = argv
                super().__init__([sys.executable, "-c", lab.script, *argv[1:]], **kw)

        def run(argv, **kw):
            lab.argv = argv
            return subprocess.run([sys.executable, "-c", lab.script, *argv[1:]], **kw)

        runner.shutil = SimpleNamespace(which=lambda name: name if lab.installed else None)
        runner.subprocess = SimpleNamespace(**{k: getattr(subprocess, k) for k in dir(subprocess) if k[0] != "_"})
        runner.subprocess.Popen, runner.subprocess.run = Popen, run
        runner._addresses = lambda host: ["10.0.0.7"]
        return self

    def __exit__(self, *_):
        runner.shutil, runner.subprocess, runner._addresses = self.real

    def go(self, tool, target="10.0.0.5", **kw):
        self.argv = None
        return runner.run_tool(self.conn, self.eng, tool, target, **{"approved": True, **kw})

    def last(self):
        e = db.get_timeline(self.conn, self.eng["id"])[0]
        return e["kind"], e["message"]


def refused(error, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except error as exc:
        return str(exc)
    raise AssertionError(f"accepted {a} {kw}")


def check_stays_on_the_checked_host():
    """These tools leave the checked host by themselves unless they are told not to."""
    with Lab() as lab:
        for tool, flag in (("whatweb", "--follow-redirect=same-site"), ("sqlmap", "--ignore-redirects"),
                           ("arjun", "--disable-redirects"), ("nuclei", "-dr")):
            lab.go(tool, "http://web.acme.test/")
            assert flag in lab.argv, (tool, lab.argv)
        # without --dc, kerbrute asks DNS which domain controller to spray
        lab.go("kerbrute", "acme.test")
        assert lab.argv[lab.argv.index("--dc") + 1] == "acme.test", lab.argv


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_exec_runner: all passed")
