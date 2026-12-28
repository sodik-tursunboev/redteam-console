"""The local API as a browser, a website and the network see it. Run: python tests/test_exec_api.py
(from backend/). Starts the console on a free loopback port; the only "tool" is a script that sleeps."""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)


class Console:
    """A running console with its own database. PATH holds nothing but `tools`."""

    def __init__(self, tools=""):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.tools = tools

    def __enter__(self):
        env = {**os.environ, "RTC_DB": ":memory:", "PATH": self.tools}
        self.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--port", str(self.port),
                                      "--log-level", "critical"], cwd=BACKEND, env=env)
        for _ in range(200):
            try:
                self.call("GET", "/api/engagements")
                return self
            except ConnectionRefusedError:
                assert self.proc.poll() is None, "the console did not start"
                time.sleep(0.05)
        raise AssertionError("the console did not answer")

    def __exit__(self, *_):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()

    def call(self, method, path, body=None, **headers):
        """(status, headers, text). A header given as None is left out."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Host": f"127.0.0.1:{self.port}", **{k.replace("_", "-"): v for k, v in headers.items()}}
        if body is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/json"
        c.putrequest(method, path, skip_host=True)
        data = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        for k, v in {**headers, "Content-Length": str(len(data))}.items():
            if v is not None:
                c.putheader(k, v)
        c.endheaders(data)
        r = c.getresponse()
        out = r.status, dict(r.getheaders()), r.read().decode()
        c.close()
        return out


def check_only_the_console_itself():
    """There is no login. A website open in the operator's browser can still send requests to 127.0.0.1."""
    with Console() as c:
        me = f"127.0.0.1:{c.port}"
        new = {"name": "x", "scope": ["10.0.0.5"]}

        def engagements():
            return len(json.loads(c.call("GET", "/api/engagements")[2]))

        # the console's own page, curl, and an SSH tunnel on another port
        for ok in ({}, {"Origin": f"http://{me}"}, {"Host": f"localhost:{c.port}", "Origin": f"http://localhost:{c.port}"},
                   {"Host": "LOCALHOST:9000", "Origin": "http://localhost:9000"}, {"Host": "localhost"},
                   {"Host": f"[::1]:{c.port}", "Origin": f"http://[::1]:{c.port}"}):
            before = engagements()
            assert c.call("POST", "/api/engagements", new, **ok)[0] == 200, ok
            assert engagements() == before + 1
            assert c.call("GET", "/", **ok)[0] == 200, ok
        assert c.call("GET", "/web/vendor/3d-force-graph.min.js")[0] == 200
        assert c.call("POST", "/api/engagements/1/persistence", {"mechanism": "task"})[0] == 200

        # a website: a plain form post needs no permission from the server, and these routes take no body.
        # http://localhost:3000 is the vulnerable lab, http://127.0.0.1 without the port is another server
        before = engagements()
        for origin in ("http://evil.test", "null", "http://localhost:3000", "http://127.0.0.1", f"https://{me}",
                       f"http://{me}.evil.test", f"http://localhost:{c.port}", ""):
            for path, body in (("/api/engagements/1/persistence/1/removed", None), ("/api/engagements/1/correlate", None),
                               ("/api/engagements", new), ("/api/engagements/1/run", {"tool": "nmap", "target": "10.0.0.5"})):
                for kind in ("text/plain", "application/x-www-form-urlencoded", "application/json", None):
                    got = c.call("POST", path, body, Origin=origin, Content_Type=kind)
                    assert got[0] == 403, (origin, path, kind, got)
        # DNS rebinding: evil.test points to 127.0.0.1, so its page is "same origin" with the console
        for host in ("evil.test", f"evil.test:{c.port}", f"127.0.0.1.evil.test:{c.port}", "localhost.evil.test",
                     f"evil@127.0.0.1:{c.port}", "10.0.0.7:8000", "0.0.0.0", "localhost.", "", "[::1", "[::2]:8000"):
            for path in ("/", "/api/engagements", "/api/engagements/1/export.json", "/web/index.html", "/docs"):
                assert c.call("GET", path, Host=host)[0] == 403, (host, path)
            assert c.call("POST", "/api/engagements", new, Host=host, Origin=f"http://{host}")[0] == 403, host
        assert engagements() == before
        assert json.loads(c.call("GET", "/api/engagements/1/persistence")[2])["outstanding"] == 1

        # no other site may show the console in a frame and have the operator click "approve write"
        for path in ("/", "/api/engagements/1/report", "/web/index.html"):
            headers = {k.lower(): v for k, v in c.call("GET", path)[1].items()}
            assert headers.get("x-frame-options") == "DENY" and headers.get("x-content-type-options") == "nosniff", path
            assert "access-control-allow-origin" not in headers
            if path.endswith("/report"):  # built from what targets sent: no script may run in it
                assert headers.get("content-security-policy", "").startswith("default-src 'none';"), headers


def check_only_this_computer():
    """With --host 0.0.0.0 the port is open to the network, and there is still no login."""
    os.environ["RTC_DB"] = ":memory:"
    import asyncio
    import app

    def ask(client):
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)
        asyncio.run(app.app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                             "scheme": "http", "path": "/api/engagements", "raw_path": b"/api/engagements",
                             "query_string": b"", "root_path": "", "headers": [(b"host", b"localhost:8000")],
                             "client": client, "server": ("127.0.0.1", 8000)}, receive, send))
        return sent[0]["status"]

    for client in (("127.0.0.1", 5), ("127.0.0.9", 5), ("::1", 5), ("::ffff:127.0.0.1", 5)):
        assert ask(client) == 200, client
    for client in (("192.168.1.20", 5), ("10.0.0.5", 5), ("fe80::1", 5), ("::ffff:192.168.1.20", 5), ("127.evil.test", 5), None):
        assert ask(client) == 403, client


def check_stopping_the_console_stops_the_tool():
    """Ctrl+C and closing the terminal are the emergency stop. A scan must not outlive the console."""
    if os.name == "nt":  # needs POSIX signals and a script as a program
        return
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        with tempfile.TemporaryDirectory() as d:
            beat = os.path.join(d, "beat")
            with open(os.path.join(d, "nmap"), "w", encoding="utf-8") as f:
                f.write(f"#!{sys.executable}\nimport time\n"
                        f"for _ in range(300):\n    open({beat!r}, 'a').write('.')\n    time.sleep(0.05)\n")
            os.chmod(f.name, 0o700)

            def beats():
                return os.path.getsize(beat) if os.path.exists(beat) else 0

            with Console(d) as c:
                assert c.call("POST", "/api/engagements", {"name": "x", "scope": ["10.0.0.5"]})[0] == 200

                def scan():
                    try:
                        c.call("POST", "/api/engagements/1/run", {"tool": "nmap", "target": "10.0.0.5"})
                    except (OSError, http.client.HTTPException):
                        pass
                t = threading.Thread(target=scan)
                t.start()
                for _ in range(200):
                    if beats():
                        break
                    time.sleep(0.05)
                assert beats(), "the tool did not start"
                c.proc.send_signal(sig)
                c.proc.wait(10)
                time.sleep(0.2)
                last = beats()
                time.sleep(0.5)
                assert beats() == last, f"the tool went on after {sig.name}"
                t.join()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("check_"):
            fn()
    print("test_exec_api: all passed")
