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
