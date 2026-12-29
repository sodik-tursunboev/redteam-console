"""How the runner starts tools and what it believes afterwards. Run: python tests/test_exec_runner.py
(from backend/). No real tool is started: every process here is this Python with a one-line script."""
import os
import subprocess
import sys
import tempfile
import threading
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
            if argv[0].lower().endswith("taskkill.exe"):  # how the runner stops a tool on Windows
                return subprocess.run(argv, **kw)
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

    def started(self, tool, target, **kw):
        """For checks of the command line only: the fake tool prints nothing useful, which is a failed run."""
        try:
            self.go(tool, target, **kw)
        except runner.ToolFailed:
            pass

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
            lab.started(tool, "http://web.acme.test/")
            assert flag in lab.argv, (tool, lab.argv)
        # nuclei has the target call its makers' public servers unless told not to
        lab.started("nuclei", "http://web.acme.test/")
        assert "-ni" in lab.argv, lab.argv
        # a known CVE is matched by version, and nmap reports none without this
        lab.started("nmap", "web.acme.test")
        assert "-sV" in lab.argv, lab.argv
        # without --dc, kerbrute asks DNS which domain controller to spray
        lab.started("kerbrute", "acme.test")
        assert lab.argv[lab.argv.index("--dc") + 1] == "acme.test", lab.argv


def check_wordlist_cannot_replace_the_host():
    """ffuf reads -w as "file:KEYWORD" and as a comma list. With the keyword web.acme.test, each line
    of the file would take the place of the checked host in the URL."""
    with tempfile.TemporaryDirectory() as d, Lab("import sys; open(sys.argv[8], 'w').write('{\"results\": []}')") as lab:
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
                lab.started(tool, "acme.test", creds="u:p")  # a folder is not read as a list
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


HOLD = "import subprocess, sys; subprocess.Popen([sys.executable, '-c', %r]); " + "import time; time.sleep(60)"


def check_timeout_stops_everything():
    """testssl.sh runs openssl and gowitness runs a browser. "timed out" must mean that they stopped too."""
    with tempfile.TemporaryDirectory() as d:
        marker = os.path.join(d, "still-scanning")
        with Lab(HOLD % f"import time; time.sleep(3); open({marker!r}, 'w')") as lab:
            began = time.monotonic()
            assert "timed out after 1 s" in refused(runner.ToolFailed, lab.go, "nmap", timeout=1)
            assert time.monotonic() - began < 3 and "timed out" in lab.last()[1]
            time.sleep(4)
            assert not os.path.exists(marker), "a child of the tool went on after the timeout"


def check_closing_the_console_stops_the_tool():
    """A tool has its own process group, so Ctrl+C in the terminal does not reach it: stop_all does."""
    result = []
    with Lab("import time; print('{\"url\": \"http://10.0.0.5\"}', flush=True); time.sleep(60)") as lab:
        t = threading.Thread(target=lambda: result.append(refused(runner.ToolFailed, lab.go, "httpx")))
        t.start()
        try:
            while not runner._running and t.is_alive():
                time.sleep(0.05)
            time.sleep(0.5)
            runner.stop_all()
            t.join(5)
            assert result and "console was closed" in result[0], result
            assert "failed" in lab.last()[1] and not runner._running
            refused(runner.ToolFailed, lab.go, "httpx")  # and none is started afterwards
        finally:
            runner._closing.clear()


def check_no_input_from_the_console():
    """nuclei and httpx take extra targets from a pipe on stdin, whatever -u says."""
    seen, real = [], runner.TOOLS["httpx"]
    runner.TOOLS["httpx"] = {**real, "parse": lambda raw: seen.append(raw) or []}
    keep = os.dup(0)
    r, w = os.pipe()
    try:
        os.write(w, b"8.8.8.8\n")
        os.close(w)
        os.dup2(r, 0)
        with Lab("import sys; print('got', repr(sys.stdin.read()))") as lab:
            lab.go("httpx")
        assert seen[-1].strip() == "got ''", seen
    finally:
        os.dup2(keep, 0)
        os.close(keep)
        os.close(r)
        runner.TOOLS["httpx"] = real


def check_output_limit():
    """A target decides how much a tool prints. It must not fill the memory or the disk."""
    limit, runner.MAX_OUTPUT = runner.MAX_OUTPUT, 100_000
    try:
        for tool, script in (("httpx", "while True: print('x' * 1000)"), ("httpx", "print('x' * 200_000)"),
                             ("masscan", "import sys; open(sys.argv[-1], 'w').write(' ' * 200_000)")):
            with Lab(script) as lab:
                began = time.monotonic()
                assert "output" in refused(runner.ToolFailed, lab.go, tool, timeout=30)
                assert time.monotonic() - began < 10
    finally:
        runner.MAX_OUTPUT = limit


def check_odd_bytes_do_not_hide_results():
    """One byte that is not UTF-8 in a page title once threw away the whole result."""
    line = b'{"url": "http://10.0.0.5", "status_code": 200, "title": "caf\xe9"}'
    with Lab(f"import sys; sys.stdout.buffer.write({line!r})") as lab:
        assert lab.go("httpx")["count"] == 1
    with Lab(f"import sys; open(sys.argv[-1], 'wb').write({b'[' + line + b']'!r})") as lab:
        assert lab.go("gowitness")["count"] == 1


def check_no_invented_results():
    """A live run that could not happen must not fill the client's workspace with the bundled demo data,
    and must not be reported as "0 findings"."""
    with Lab(installed=False) as lab:
        for tool in runner.TOOLS:
            assert "not installed" in refused(ValueError, lab.go, tool, creds="u:p", wordlist=__file__), tool
        ws = db.get_workspace(lab.conn, lab.eng["id"])
        assert not any(ws.values()), ws
        assert lab.go("nmap", use_sample=True)["source"] == "sample"
    # wrong flags, or another program with the same name (Python's own "httpx" command)
    with Lab("import sys; print('usage: ...'); sys.exit(2)") as lab:
        for tool in ("httpx", "getuserspns", "whatweb", "netexec"):
            assert "exit code 2" in refused(runner.ToolFailed, lab.go, tool, creds="u:p"), tool
            assert "failed: exit code 2" in lab.last()[1]
    # ssh-audit and testssl use the exit code to say that they found something
    with Lab("import sys; print('{\"url\": \"http://10.0.0.5\"}'); sys.exit(3)") as lab:
        assert lab.go("httpx")["count"] == 1
    # a tool that was killed has not finished, whatever it had printed
    if os.name != "nt":
        with Lab("import os; print('{\"url\": \"http://10.0.0.5\"}', flush=True); os.kill(os.getpid(), 9)") as lab:
            assert "killed" in refused(runner.ToolFailed, lab.go, "httpx")


def check_the_timeline_knows_before_the_target():
    """If the console dies during a scan, the timeline must already say that the target was contacted."""
    seen = []
    with Lab() as lab:
        real = runner._run
        runner._run = lambda argv, timeout: seen.append(lab.last()) or real(argv, timeout)
        try:
            lab.go("nuclei", "http://web.acme.test/")
            lab.go("netexec", creds="u:hunter2")
        finally:
            runner._run = real
        assert seen == [("RUN", "nuclei (live) on http://web.acme.test/ started"),
                        ("RUN", "netexec (live) on 10.0.0.5 started")], seen
        # results that cannot be stored are a failed run, not a server error that nobody sees
        spec = runner.TOOLS["httpx"]
        runner.TOOLS["httpx"] = {**spec, "parse": lambda raw: [{"name": {"not": "text"}}]}
        try:
            refused(runner.ToolFailed, lab.go, "httpx")
            assert "failed" in lab.last()[1]
        finally:
            runner.TOOLS["httpx"] = spec


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_exec_runner: all passed")
