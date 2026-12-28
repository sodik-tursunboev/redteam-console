"""FastAPI wiring for the recon slice. Run: uvicorn app:app --reload (from backend/)."""
from __future__ import annotations

import csv
import datetime
import io
import ipaddress
import os
import re
import signal
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import adgraph
import attack_map
import credimport
import aipentester
import db
import intel
import parsers
import postex
import report
import runner
import scope
import vulnmap
import webimport

SAMPLES = os.path.join(os.path.dirname(__file__), "samples")

DB_PATH = os.environ.get("RTC_DB", os.path.join(os.path.dirname(__file__), "redteam.db"))
WEBDIR = os.path.join(os.path.dirname(__file__), "..", "web")
WEB = os.path.join(WEBDIR, "index.html")


@asynccontextmanager
async def _lifespan(_app):
    """Ctrl+C, a stop signal or a closed terminal must end a running tool too. Tools run in their own
    process group (runner._run) and do not get these signals, so stop them first."""
    before = {}

    def stop(sig, frame):
        runner.stop_all()
        if callable(before[sig]):
            before[sig](sig, frame)
        else:  # the default action, which ends the process
            signal.signal(sig, before[sig])
            signal.raise_signal(sig)

    if threading.current_thread() is threading.main_thread():
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None and signal.getsignal(sig) not in (None, signal.SIG_IGN):
                before[sig] = signal.getsignal(sig)
                signal.signal(sig, stop)
    yield
    runner.stop_all()


app = FastAPI(title="Red-Team Console", lifespan=_lifespan)
conn = db.connect(DB_PATH)
app.mount("/web", StaticFiles(directory=WEBDIR), name="web")   # serves vendored cytoscape.min.js

_LOCAL_HOST = re.compile(r"(localhost|127(\.[0-9]{1,3}){3}|\[::1\])(:[0-9]{1,5})?")


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.removeprefix("::ffff:")).is_loopback
    except ValueError:
        return False


@app.middleware("http")
async def _only_this_console(request: Request, call_next):
    """There is no login, so answer only this computer, and in a browser only the console's own pages.

    - The caller must be on loopback, even if the server was started with --host 0.0.0.0.
    - Host must be a loopback name: any website can point its own name at 127.0.0.1 (DNS rebinding).
    - A browser names the page that sent a POST in Origin, and that must be the console itself. Another
      port on localhost, such as the vulnerable lab, is another origin. curl sends no Origin.
    """
    host = request.headers.get("host", "").lower()
    origin = request.headers.get("origin")
    if not _is_loopback(request.client.host if request.client else ""):
        why = "the console has no login, so it only answers this computer; use an SSH tunnel to reach it from another"
    elif not _LOCAL_HOST.fullmatch(host):
        why = "open the console as http://127.0.0.1 or http://localhost"
    elif origin is not None and origin.lower() != f"{request.url.scheme}://{host}":
        why = "the request came from another website"
    else:
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"  # no other site may frame it and steer the clicks
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response
    return JSONResponse({"detail": f"refused: {why}"}, 403)


class NewEngagement(BaseModel):
    name: str
    scope: list[str] = []


class RunReq(BaseModel):
    tool: str
    target: str
    use_sample: bool = False
    wordlist: str | None = None
    creds: str | None = None        # user:pass per line, tested then discarded (never stored)
    protocol: str | None = None     # netexec protocol: smb/winrm/ssh/ldap/mssql
    approved: bool = False          # explicit approval for a live WRITE/active test


class IngestReq(BaseModel):
    kind: str = "bloodhound"        # "bloodhound" (SharpHound) or "certipy" (ADCS)
    source: str | None = None       # "sample" to load the bundled data
    content: str | None = None      # raw export content (when not using a bundled sample)


class PersistenceReq(BaseModel):
    mechanism: str                  # operator's label for what was placed
    host: str | None = None
    identifier: str | None = None
    notes: str | None = None


class AiReq(BaseModel):
    question: str
    model: str | None = None


class LootReq(BaseModel):
    name: str
    host: str | None = None
    kind: str | None = None
    notes: str | None = None
    sha256: str | None = None       # evidence integrity: hash of the artefact, computed by the operator


def norm_sha256(h: str | None) -> str | None:
    """Return a lowercase 64-hex digest, None for blank, or raise ValueError."""
    h = (h or "").strip().lower()
    if not h:
        return None
    if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise ValueError("sha256 must be 64 hex characters")
    return h


@app.get("/")
def index():
    return FileResponse(WEB)


@app.post("/api/engagements")
def new_engagement(body: NewEngagement):
    bad = scope.unreadable(body.scope)
    if bad:  # a skipped entry would silently widen or narrow what the client agreed to
        raise HTTPException(400, f"cannot read these scope entries: {', '.join(bad)}. "
                                 "Use an IP, 10.0.0.0/24, 10.0.0.1-20, a hostname or *.example.com, "
                                 "with ! in front to exclude")
    with conn.transaction():
        eid = db.create_engagement(conn, body.name, body.scope)
        # the scope itself, so that a later change in the database does not match the hash chain any more
        db.add_event(conn, eid, "INFO", f"engagement created with scope: {', '.join(body.scope) or 'none'}")
    return db.get_engagement(conn, eid)


@app.get("/api/engagements")
def engagements():
    return db.list_engagements(conn)


@app.get("/api/engagements/{eid}")
def engagement(eid: int):
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    return e


@app.post("/api/engagements/{eid}/run")
def run(eid: int, body: RunReq):
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    try:
        return runner.run_tool(conn, e, body.tool, body.target, body.use_sample,
                               body.wordlist, body.creds, body.protocol, approved=body.approved)
    except runner.OutOfScope as exc:
        raise HTTPException(403, str(exc))
    except runner.NeedsApproval as exc:
        raise HTTPException(428, str(exc))   # 428 Precondition Required
    except runner.ToolFailed as exc:
        raise HTTPException(502, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/engagements/{eid}/workspace")
def workspace(eid: int):
    return db.get_workspace(conn, eid)


@app.get("/api/engagements/{eid}/timeline")
def timeline(eid: int):
    return db.get_timeline(conn, eid)


_SAMPLE_FILE = {"bloodhound": "sharphound_sample.json", "certipy": "certipy_sample.json",
                "openapi": "openapi_sample.json", "zap": "zap_sample.json",
                "nessus": "nessus_sample.nessus", "secretsdump": "secretsdump_sample.txt",
                "responder": "responder_sample.txt", "ldapdomaindump": "ldapdomaindump_sample.json",
                "pingcastle": "pingcastle_sample.xml", "hashcat": "hashcat_sample.txt",
                "scoutsuite": "scoutsuite_sample.json", "prowler": "prowler_sample.json",
                "trivy": "trivy_sample.json", "linpeas": "linpeas_sample.txt",
                "sliver": "sliver_sample.json", "msfloot": "msfloot_sample.json",
                "grype": "grype_sample.json"}
_INGEST = {"certipy": adgraph.ingest_certipy, "openapi": webimport.ingest_openapi,
           "zap": webimport.ingest_zap, "bloodhound": adgraph.ingest,
           "nessus": vulnmap.ingest_nessus, "secretsdump": credimport.ingest_secretsdump,
           "responder": credimport.ingest_responder, "ldapdomaindump": webimport.ingest_ldapdomaindump,
           "pingcastle": webimport.ingest_pingcastle, "hashcat": webimport.ingest_hashcat,
           "scoutsuite": webimport.ingest_scoutsuite, "prowler": webimport.ingest_prowler,
           "trivy": vulnmap.ingest_trivy, "linpeas": postex.ingest_linpeas,
           "sliver": postex.ingest_sliver, "msfloot": postex.ingest_msfloot,
           "grype": vulnmap.ingest_grype}


@app.post("/api/engagements/{eid}/ingest")
def ingest_ad(eid: int, body: IngestReq):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    if body.kind not in _SAMPLE_FILE:
        raise HTTPException(400, f"unknown kind: {body.kind}")
    if body.source == "sample":
        with open(os.path.join(SAMPLES, _SAMPLE_FILE[body.kind]), encoding="utf-8") as f:
            text = f.read()
        db.add_event(conn, eid, "INFO", f"{body.kind} import uses the bundled demo data (sample)")
    elif body.content:
        text = body.content
    else:
        raise HTTPException(400, "provide source='sample' or content=<export>")
    try:
        return _INGEST[body.kind](conn, eid, text)
    except parsers.BadOutput as exc:  # not "0 findings": the operator would believe it
        db.add_event(conn, eid, "INFO", f"{body.kind} import failed: {exc}")
        raise HTTPException(400, f"nothing imported. {exc}")


@app.get("/api/engagements/{eid}/graph")
def graph(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    return db.get_graph(conn, eid)


@app.get("/api/engagements/{eid}/attack-paths")
def attack_paths(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    return {"paths": adgraph.attack_paths(conn, eid), "graph": db.get_graph_counts(conn, eid),
            "unnamed": adgraph.unnamed(conn, eid)}


@app.get("/api/engagements/{eid}/persistence")
def persistence(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    return db.get_persistence(conn, eid)


@app.post("/api/engagements/{eid}/persistence")
def log_persistence(eid: int, body: PersistenceReq):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    if not body.mechanism.strip():
        raise HTTPException(400, "mechanism is required")
    pid = db.add_persistence(conn, eid, body.host, body.mechanism, body.identifier, body.notes)
    return {"id": pid, **db.get_persistence(conn, eid)}


@app.post("/api/engagements/{eid}/persistence/{pid}/removed")
def persistence_removed(eid: int, pid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    if not db.mark_persistence_removed(conn, eid, pid):
        raise HTTPException(404, "no such planted item")
    return db.get_persistence(conn, eid)


@app.post("/api/engagements/{eid}/correlate")
def correlate(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    vulns = vulnmap.correlate(db.get_services(conn, eid))
    with conn.transaction():
        for v in vulns:
            db.add_vulnerability(conn, eid, v)
        db.add_event(conn, eid, "INFO", f"CVE correlation: {len(vulns)} known vulnerabilities matched")
    return {"matched": len(vulns), "vulnerabilities": db.get_workspace(conn, eid)["vulnerabilities"]}


@app.post("/api/engagements/{eid}/loot")
def log_loot(eid: int, body: LootReq):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    if not body.name.strip():
        raise HTTPException(400, "name is required")
    try:
        digest = norm_sha256(body.sha256)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    db.add_loot(conn, eid, body.name, body.host, body.kind, digest, body.notes)
    db.add_event(conn, eid, "INFO", f"loot logged: {body.name}")
    return db.get_workspace(conn, eid)


@app.get("/api/engagements/{eid}/attack")
def attack_coverage(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    return {"techniques": attack_map.observed(db.get_workspace(conn, eid),
                                              db.get_graph_edges(conn, eid), db.get_persistence(conn, eid))}


@app.get("/api/ai/status")
def ai_status():
    """Is a local model (Ollama) reachable, and which models are installed?"""
    return aipentester.status()


@app.post("/api/engagements/{eid}/ai")
def ai_ask(eid: int, body: AiReq):
    """Ask the local AI pentester a question grounded on THIS engagement's evidence."""
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    if not body.question.strip():
        raise HTTPException(400, "question is required")
    ws = db.get_workspace(conn, eid)
    persist = db.get_persistence(conn, eid)
    paths = adgraph.attack_paths(conn, eid)
    intel_res = intel.analyze({**ws, "persistence": persist}, db.get_graph_edges(conn, eid),
                              paths, db.get_graph(conn, eid)["nodes"], e["scope"])
    context = aipentester.build_context(e, intel_res, {**ws, "_paths": paths})
    try:
        out = aipentester.ask(body.question, context, body.model)
    except aipentester.Unavailable as exc:
        raise HTTPException(503, str(exc))
    db.add_event(conn, eid, "INFO", "AI pentester consulted (local model, grounded on workspace)")
    return {**out, "grounded_on": {"posture": intel_res["summary"]["posture"],
                                   "moves": intel_res["summary"]["moves"],
                                   "findings": len(ws["findings"]),
                                   "credentials": len(ws["credentials"])}}


@app.get("/api/engagements/{eid}/intel")
def engagement_intel(eid: int):
    """Correlate the whole workspace into prioritised next moves + host risk."""
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    ws = db.get_workspace(conn, eid)
    ws["persistence"] = db.get_persistence(conn, eid)   # intel reasons over cleanup state too
    return intel.analyze(ws, db.get_graph_edges(conn, eid), adgraph.attack_paths(conn, eid),
                         db.get_graph(conn, eid)["nodes"], e["scope"])


@app.get("/api/engagements/{eid}/verify")
def verify(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    return db.verify_timeline(conn, eid)


@app.get("/api/engagements/{eid}/export.json")
def export_json(eid: int):
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    ws = db.get_workspace(conn, eid)
    persist = db.get_persistence(conn, eid)
    paths = adgraph.attack_paths(conn, eid)
    edges = db.get_graph_edges(conn, eid)
    return {
        "engagement": e, "workspace": ws, "attack_paths": paths,
        "persistence": persist, "endpoints": ws.get("endpoints", []),
        "techniques": attack_map.observed(ws, edges, persist),
        "intel": intel.analyze({**ws, "persistence": persist}, edges, paths,
                               db.get_graph(conn, eid)["nodes"], e["scope"]),
        "timeline": db.get_timeline(conn, eid), "audit": db.verify_timeline(conn, eid),
    }


def _cell(value) -> str:
    """A CSV cell that a spreadsheet shows as text. Targets choose page titles and banners, and a
    cell that starts like a formula would run on the reader's computer."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else text


@app.get("/api/engagements/{eid}/findings.csv")
def export_csv(eid: int):
    if not db.get_engagement(conn, eid):
        raise HTTPException(404, "no such engagement")
    demo = "-with-demo-data" if any("(sample)" in t["message"] for t in db.get_timeline(conn, eid)) else ""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "finding", "tool", "host", "detail"])
    for f in db.get_workspace(conn, eid)["findings"]:
        w.writerow([_cell(f.get(k)) for k in ("severity", "name", "tool", "host", "detail")])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=findings-{eid}{demo}.csv"})


@app.get("/api/engagements/{eid}/report", response_class=HTMLResponse)
def engagement_report(eid: int):
    e = db.get_engagement(conn, eid)
    if not e:
        raise HTTPException(404, "no such engagement")
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    ws = db.get_workspace(conn, eid)
    persist = db.get_persistence(conn, eid)
    edges = db.get_graph_edges(conn, eid)
    paths = adgraph.attack_paths(conn, eid)
    techniques = attack_map.observed(ws, edges, persist)
    moves = intel.analyze({**ws, "persistence": persist}, edges, paths,
                          db.get_graph(conn, eid)["nodes"], e["scope"])
    page = report.render_html(e, ws, db.get_timeline(conn, eid), now,
                              paths, persist, techniques,
                              db.verify_timeline(conn, eid), moves, adgraph.unnamed(conn, eid))
    # The report is made of text that targets sent and needs no script or outside file, so allow none
    return HTMLResponse(page, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
