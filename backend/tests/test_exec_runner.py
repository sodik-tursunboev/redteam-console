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


def check_wordlist_cannot_replace_the_host():
    """ffuf reads -w as "file:KEYWORD" and as a comma list. With the keyword web.acme.test, each line
    of the file would take the place of the checked host in the URL."""
    with tempfile.TemporaryDirectory() as d, Lab("import sys; open(sys.argv[8], 'w').write('{}')") as lab:
        words = os.path.join(d, "words.txt")
        with open(words, "w", encoding="utf-8") as f:
            f.write("admin\n")
        for bad in (words + ":web.acme.test", words + "," + words + ":web.acme.test", "-", "-w", d,
                    os.path.join(d, "missing.txt")):
            refused(ValueError, lab.go, "ffuf", "http://web.acme.test/", wordlist=bad)
            assert lab.argv is None, (bad, lab.argv)
        lab.go("ffuf", "http://web.acme.test/", wordlist=words)
        assert lab.argv[lab.argv.index("-w") + 1] == os.path.abspath(words), lab.argv


def check_target_is_not_a_file():
    """nikto -h, nxc and dnsx -d open a file with the target's name and take the targets from it."""
    here = os.getcwd()
    with tempfile.TemporaryDirectory() as d, Lab() as lab:
        os.chdir(d)
        try:
            with open("web.acme.test", "w", encoding="utf-8") as f:
                f.write("8.8.8.8\n")
            os.mkdir("acme.test")
            for tool in ("nikto", "netexec", "dnsx"):
                refused(runner.OutOfScope, lab.go, tool, "web.acme.test", creds="u:p")
                assert lab.argv is None and lab.last()[0] == "BLOCKED", (tool, lab.argv)
                lab.go(tool, "acme.test", creds="u:p")  # a folder is not read as a list
                assert lab.argv, tool
            assert lab.go("nikto", "web.acme.test", use_sample=True)["source"] == "sample"
        finally:
            os.chdir(here)


def check_netexec_credentials():
    """Each pair is tried once, as typed. The passwords leave no file and no open handle behind."""
    show = "import sys; a = sys.argv; print(repr([open(a[a.index(f) + 1]).read() for f in ('-u', '-p')]))"
    seen, real = [], runner.TOOLS["netexec"]
    runner.TOOLS["netexec"] = {**real, "parse": lambda raw: seen.append(raw) or []}
    fds, fd = [], os.dup(0)
    os.close(fd)
    try:
        with Lab(show) as lab:
            lab.go("netexec", creds="ACME\\ann:pa:ss\nbob:\n\nno pair here\n", protocol="winrm")
            a = lab.argv
            assert a[:3] == ["nxc", "winrm", "10.0.0.5"], a
            assert "--no-bruteforce" in a, "every password would be tried on every account, and lock them"
            assert seen[-1].strip() == repr(["ACME\\ann\nbob\n", "pa:ss\n\n"]), seen[-1]
            files = [a[a.index(f) + 1] for f in ("-u", "-p")]
            assert not any(os.path.exists(f) for f in files), files
            assert not any("pa:ss" in part for part in a), a
            fds = [os.dup(0)]  # an open handle keeps the file on disk on Windows
            assert fds == [fd], "netexec left its credential files open"
            # the protocol becomes a word on the command line, so only known ones are taken
            for bad in ("--help", "-x whoami", "smb 8.8.8.8", "SMB\n", "ftp"):
                refused(ValueError, lab.go, "netexec", creds="a:b", protocol=bad)
                assert lab.argv is None, bad
            for creds in ("", "no pair here", None):
                refused(ValueError, lab.go, "netexec", creds=creds)
                assert lab.argv is None, creds
    finally:
        runner.TOOLS["netexec"] = real
        for f in fds:
            os.close(f)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_exec_runner: all passed")
