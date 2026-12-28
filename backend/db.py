"""SQLite workspace store. One engagement -> many hosts/services/findings/events.

Stdlib sqlite3 only, no ORM. The data model IS the product (every tool writes
here), so it's worth keeping explicit.
# ponytail: plain sqlite3; reach for SQLAlchemy only if the schema outgrows this.
"""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import sqlite3
import threading


class _Result:
    """The rows of one statement, read completely. See _Conn.execute."""
    def __init__(self, cur):
        self._rows = iter(cur.fetchall())
        self.lastrowid, self.rowcount = cur.lastrowid, cur.rowcount

    def __iter__(self):
        return self._rows

    def fetchone(self):
        return next(self._rows, None)

    def fetchall(self) -> list:
        return list(self._rows)


class _Conn(sqlite3.Connection):
    """One shared connection is used across FastAPI's threadpool (a page refresh
    fires ~8 parallel requests). A raw sqlite3 connection is not safe for
    concurrent use and raises 'bad parameter or other API misuse' under load, so
    serialize every statement on one reentrant lock. Ample for this app's volume.
    # ponytail: global lock; per-request connections if write throughput ever matters.
    """
    _lock = threading.RLock()
    _depth = 0

    @contextlib.contextmanager
    def transaction(self):
        """All writes in the block are kept, or none. No other thread or process can write in
        between, so a read followed by a write is safe here. Nests: the outermost block commits,
        and commit() inside a block does nothing."""
        with self._lock:
            if not self._depth:
                super().commit()  # rows left open by a writer outside any block are not ours to roll back
                super().execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                if self._depth == 1:
                    super().rollback()
                raise
            else:
                if self._depth == 1:
                    super().commit()
            finally:
                self._depth -= 1

    def execute(self, *a, **k):
        """Reads the rows under the lock too. The same SQL text shares one prepared statement, so rows
        read after it were taken from another thread's query: one engagement got the scope of another."""
        with self._lock:
            return _Result(super().execute(*a, **k))

    def executemany(self, *a, **k):
        with self._lock:
            return super().executemany(*a, **k)

    def executescript(self, *a, **k):
        with self._lock:
            return super().executescript(*a, **k)

    def commit(self, *a, **k):
        with self._lock:
            if not self._depth:
                return super().commit(*a, **k)

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '[]',            -- JSON array of scope entries
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  audit_head TEXT NOT NULL DEFAULT ''          -- hash of the newest event, so a cut-off end shows
);
CREATE TABLE IF NOT EXISTS hosts(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  address TEXT NOT NULL,
  hostnames TEXT NOT NULL DEFAULT '[]',
  UNIQUE(engagement_id, address)
);
CREATE TABLE IF NOT EXISTS services(
  id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL REFERENCES hosts(id),
  port INTEGER NOT NULL,
  proto TEXT NOT NULL,
  service TEXT, product TEXT, version TEXT,
  UNIQUE(host_id, port, proto)
);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  tool TEXT NOT NULL,
  name TEXT, severity TEXT, host TEXT, detail TEXT, template TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  kind TEXT NOT NULL,                          -- RUN | BLOCKED | INFO
  message TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  prev_hash TEXT,                              -- tamper-evident hash chain (per engagement)
  hash TEXT
);
-- Validated credentials. By design there is NO password column: we record
-- which user works where, never the secret itself.
CREATE TABLE IF NOT EXISTS credentials(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  username TEXT NOT NULL,
  domain TEXT,
  host TEXT NOT NULL,
  protocol TEXT,
  admin INTEGER NOT NULL DEFAULT 0,
  tool TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(engagement_id, username, domain, host, protocol)
);
-- AD / identity graph (ingested from SharpHound). Edges keyed by node name.
CREATE TABLE IF NOT EXISTS graph_nodes(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  ntype TEXT NOT NULL,                         -- User | Group | Computer | Domain | ...
  name TEXT NOT NULL,
  sid TEXT,
  high_value INTEGER NOT NULL DEFAULT 0,
  owned INTEGER NOT NULL DEFAULT 0,            -- set from validated credentials
  props TEXT NOT NULL DEFAULT '{}',
  UNIQUE(engagement_id, name)
);
CREATE TABLE IF NOT EXISTS graph_edges(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  src TEXT NOT NULL, dst TEXT NOT NULL, etype TEXT NOT NULL,
  UNIQUE(engagement_id, src, dst, etype)
);
-- Known-CVE matches for discovered services (from the correlator).
CREATE TABLE IF NOT EXISTS vulnerabilities(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  cve TEXT NOT NULL,
  cvss REAL,
  title TEXT,
  host TEXT,
  service TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(engagement_id, cve, host)
);
-- Loot: captured artefacts (files, screenshots, dumps). Logged by the operator;
-- no secret material is stored here, only a name/hash/reference.
CREATE TABLE IF NOT EXISTS loot(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  name TEXT NOT NULL, host TEXT, kind TEXT, sha256 TEXT, notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
-- Web endpoints (from OpenAPI import, arjun param discovery).
CREATE TABLE IF NOT EXISTS endpoints(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  auth INTEGER NOT NULL DEFAULT 0,
  params TEXT NOT NULL DEFAULT '[]',   -- JSON array of parameter names
  source TEXT,
  UNIQUE(engagement_id, method, path)
);
-- Persistence cleanup register: a logbook of anything the operator PLACED on a
-- target during an authorised test, so it is tracked and removed afterwards.
-- The console never touches a target here — entries are logged by hand.
CREATE TABLE IF NOT EXISTS persistence(
  id INTEGER PRIMARY KEY,
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  host TEXT,
  mechanism TEXT NOT NULL,            -- operator's own label for what was placed
  identifier TEXT,                    -- name/path so it can be found at cleanup
  notes TEXT,
  status TEXT NOT NULL DEFAULT 'PLANTED' CHECK (status IN ('PLANTED','REMOVED')),
  planted_at TEXT NOT NULL DEFAULT (datetime('now')),
  removed_at TEXT
);
"""


def _private(path: str) -> None:
    """Make the file readable by its owner only: it lists the client's hosts, accounts and holes.
    sqlite would create it with the umask (usually world-readable); its journal copies the mode.
    On Windows the file takes the permissions of its folder."""
    if os.name == "posix" and path != ":memory:":
        with contextlib.suppress(OSError):  # a path that cannot be opened is reported by sqlite
            os.close(os.open(path, os.O_CREAT, 0o600))
            os.chmod(path, 0o600)


def connect(path: str) -> sqlite3.Connection:
    _private(path)
    conn = sqlite3.connect(path, check_same_thread=False, factory=_Conn, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn) -> None:
    """Bring a file written by an older version up to date."""
    def missing(table, col):
        return col not in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}

    with conn.transaction():
        if missing("events", "hash"):  # from before the hash chain: chain what is there, and say so
            for col in ("prev_hash", "hash"):
                conn.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT")
            heads: dict[int, str] = {}
            counts: dict[int, int] = {}
            for r in conn.execute("SELECT * FROM events ORDER BY id").fetchall():
                eid, prev = r["engagement_id"], heads.get(r["engagement_id"], "")
                heads[eid] = _event_hash(prev, eid, r["kind"], r["message"], r["created_at"])
                counts[eid] = counts.get(eid, 0) + 1
                conn.execute("UPDATE events SET prev_hash=?, hash=? WHERE id=?", (prev, heads[eid], r["id"]))
        else:
            counts = {}
        if missing("engagements", "audit_head"):
            conn.execute("ALTER TABLE engagements ADD COLUMN audit_head TEXT NOT NULL DEFAULT ''")
            conn.execute("UPDATE engagements SET audit_head = COALESCE((SELECT hash FROM events "
                         "WHERE engagement_id = engagements.id ORDER BY id DESC LIMIT 1), '')")
        for eid, n in counts.items():
            add_event(conn, eid, "INFO", f"database upgraded: the {n} events before this one were written "
                                         "without a hash and were hashed now")


# --- engagements ---------------------------------------------------------

def create_engagement(conn, name: str, scope: list[str]) -> int:
    cur = conn.execute(
        "INSERT INTO engagements(name, scope) VALUES (?, ?)",
        (name, json.dumps(scope)),
    )
    conn.commit()
    return cur.lastrowid


def list_engagements(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM engagements ORDER BY id DESC").fetchall()
    return [_eng(r) for r in rows]


def get_engagement(conn, eid: int) -> dict | None:
    r = conn.execute("SELECT * FROM engagements WHERE id = ?", (eid,)).fetchone()
    return _eng(r) if r else None


def _eng(r) -> dict:
    return {"id": r["id"], "name": r["name"], "scope": json.loads(r["scope"]),
            "created_at": r["created_at"]}


# --- writes from the runner ---------------------------------------------

def upsert_host(conn, eid: int, address: str, hostnames: list[str]) -> int:
    r = conn.execute(
        """INSERT INTO hosts(engagement_id, address, hostnames) VALUES (?, ?, ?)
           ON CONFLICT(engagement_id, address)  -- a scanner that does not know the names must not erase them
           DO UPDATE SET hostnames = (SELECT json_group_array(value) FROM (
             SELECT value FROM json_each(hosts.hostnames) UNION SELECT value FROM json_each(excluded.hostnames)))
           RETURNING id""",
        (eid, address, json.dumps(hostnames)),
    ).fetchone()
    return r["id"]


def upsert_service(conn, host_id: int, s: dict) -> None:
    conn.execute(
        """INSERT INTO services(host_id, port, proto, service, product, version)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(host_id, port, proto)  -- a port sweep has no product or version: keep the known ones
           DO UPDATE SET service=excluded.service, product=excluded.product, version=excluded.version
           WHERE excluded.product IS NOT NULL OR excluded.version IS NOT NULL
              OR (excluded.service IS NOT NULL AND excluded.service IS NOT services.service)""",
        (host_id, s["port"], s["proto"], s.get("service"), s.get("product"), s.get("version")),
    )


def add_finding(conn, eid: int, tool: str, f: dict) -> None:
    conn.execute(
        """INSERT INTO findings(engagement_id, tool, name, severity, host, detail, template)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (eid, tool, f.get("name"), f.get("severity"), f.get("host"),
         f.get("matched_at"), f.get("template")),
    )


def add_credential(conn, eid: int, c: dict, tool: str) -> None:
    """Store a VALIDATED credential. Never pass or store the password here."""
    key = (eid, c["user"], c.get("domain"), c.get("host"), c.get("protocol"))
    admin = 1 if c.get("admin") else 0
    if not conn.execute(  # UNIQUE never matches a missing domain, so look for the row first
            "UPDATE credentials SET admin=?, tool=? WHERE engagement_id=? AND username=? AND domain IS ? "
            "AND host IS ? AND protocol IS ?", (admin, tool, *key)).rowcount:
        conn.execute(
            """INSERT INTO credentials(engagement_id, username, domain, host, protocol, admin, tool)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(engagement_id, username, domain, host, protocol)
               DO UPDATE SET admin = excluded.admin, tool = excluded.tool""", (*key, admin, tool))
    # the graph may already be loaded; its names are upper case, so this is an index lookup ("A" follows "@")
    cred = {"username": c["user"], "domain": c.get("domain"), "protocol": c.get("protocol")}
    user = _account(cred)[0]
    _mark_owned(conn, eid, cred, conn.execute(
        "SELECT id, name FROM graph_nodes WHERE engagement_id=? AND ntype='User' AND name >= ? AND name < ?",
        (eid, user + "@", user + "A")).fetchall())


def _event_hash(prev_hash: str, eid: int, kind: str, message: str, created_at: str) -> str:
    row = json.dumps([eid, kind, message, created_at], separators=(",", ":"))
    return hashlib.sha256((prev_hash + row).encode()).hexdigest()


def add_event(conn, eid: int, kind: str, message: str) -> None:
    """Append a timeline event, chained: hash = sha256(prev_hash + canonical(row)).

    Reading the last hash and adding the next one is one step: two runs that finish together
    would otherwise both build on the same event, and the log would look tampered with."""
    with conn.transaction():
        created_at = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
        eng = conn.execute("SELECT audit_head FROM engagements WHERE id=?", (eid,)).fetchone()
        last = conn.execute("SELECT hash FROM events WHERE engagement_id=? ORDER BY id DESC LIMIT 1", (eid,)).fetchone()
        prev_hash = (last["hash"] if last and last["hash"] else "")
        head = eng["audit_head"] if eng else ""
        if head and not conn.execute("SELECT 1 FROM events WHERE engagement_id=? AND hash=?", (eid, head)).fetchone():
            prev_hash = head  # the newest events are gone: do not let a new one paper over the gap
        h = _event_hash(prev_hash, eid, kind, message, created_at)
        conn.execute(
            "INSERT INTO events(engagement_id, kind, message, created_at, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
            (eid, kind, message, created_at, prev_hash, h))
        conn.execute("UPDATE engagements SET audit_head=? WHERE id=?", (h, eid))


def verify_timeline(conn, eid: int) -> dict:
    """Recompute the hash chain from the stored rows. Finds an event that was edited, inserted,
    removed (also at the end) or moved. broken_at is the event where the chain stops matching;
    when the end is missing, that is the last one left.

    The chain holds no secret, so it cannot show that someone with write access to the file
    rebuilt all of it. Only a head hash kept elsewhere (every report prints it) shows that."""
    rows = conn.execute(  # one statement, so another process cannot add an event halfway; bytes always load
        "SELECT g.audit_head, v.id, CAST(v.kind AS BLOB) kind, CAST(v.message AS BLOB) message, "
        "CAST(v.created_at AS BLOB) created_at, CAST(v.prev_hash AS BLOB) prev_hash, CAST(v.hash AS BLOB) hash "
        "FROM engagements g LEFT JOIN events v ON v.engagement_id = g.id WHERE g.id=? ORDER BY v.id", (eid,)).fetchall()
    head = rows[0]["audit_head"] if rows else ""
    rows = [r for r in rows if r["id"] is not None]
    prev_hash, seen = "", not head
    for r in rows:
        kind, message, created_at, prev, h = ((r[c] or b"").decode("utf-8", "replace") for c in
                                              ("kind", "message", "created_at", "prev_hash", "hash"))
        if prev != prev_hash or h != _event_hash(prev_hash, eid, kind, message, created_at):
            return {"ok": False, "length": len(rows), "broken_at": r["id"], "head": None}
        prev_hash = h
        seen = seen or h == head
    if not seen:
        return {"ok": False, "length": len(rows), "broken_at": rows[-1]["id"] if rows else 0, "head": None}
    return {"ok": True, "length": len(rows), "broken_at": None, "head": prev_hash}


# --- AD graph ------------------------------------------------------------

def upsert_graph_node(conn, eid: int, n: dict) -> None:
    conn.execute(
        """INSERT INTO graph_nodes(engagement_id, ntype, name, sid, high_value, props)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(engagement_id, name) DO UPDATE SET
             ntype=excluded.ntype, sid=excluded.sid,
             high_value=excluded.high_value, props=excluded.props""",
        (eid, n["ntype"], n["name"], n.get("sid"),
         1 if n.get("high_value") else 0, json.dumps(n.get("props") or {})),
    )


def add_graph_edge(conn, eid: int, src: str, dst: str, etype: str) -> None:
    conn.execute(
        """INSERT INTO graph_edges(engagement_id, src, dst, etype) VALUES (?, ?, ?, ?)
           ON CONFLICT(engagement_id, src, dst, etype) DO NOTHING""",
        (eid, src, dst, etype),
    )


# Accounts every Windows machine has locally. Without a domain they prove nothing about the domain's own.
_LOCAL_ACCOUNTS = {"ADMINISTRATOR", "GUEST", "DEFAULTACCOUNT", "WDAGUTILITYACCOUNT"}


def _account(cred) -> tuple[str, str]:
    """(USER, DOMAIN) of a credential; kerbrute writes user@domain."""
    user, _, upn = (cred["username"] or "").upper().partition("@")
    return user, (cred["domain"] or upn).upper()


def _mark_owned(conn, eid: int, cred, nodes) -> None:
    """Mark the graph users this credential opens. nodes: the User nodes with that account name.

    The name alone is not enough: ADMINISTRATOR@A.TEST is not ADMINISTRATOR@B.TEST, and neither
    is a local administrator. A short or missing domain that fits no node is accepted only when
    it cannot be a machine's own account. A captured NetNTLM exchange opens nothing by itself."""
    if cred["protocol"] == "netntlm":
        return
    user, dom = _account(cred)

    def fits(n):
        d = n["name"].upper().partition("@")[2]
        return dom in (d, d.split(".")[0])

    owned = [n for n in nodes if fits(n)]
    if not owned and "." not in dom and user not in _LOCAL_ACCOUNTS and not (dom and conn.execute(
            "SELECT 1 FROM graph_nodes WHERE engagement_id=? AND ntype='Computer' AND name >= ? AND name < ?",
            (eid, dom + ".", dom + "/")).fetchone()):
        owned = nodes
    conn.executemany("UPDATE graph_nodes SET owned=1 WHERE id=?", [(n["id"],) for n in owned])


def link_owned_from_creds(conn, eid: int) -> None:
    """Mark graph User nodes as owned when a validated credential matches them.

    This is the cross-phase link: creds proven in Foothold become attack-path
    start points in the AD graph.
    """
    with conn.transaction():
        conn.execute("UPDATE graph_nodes SET owned=0 WHERE engagement_id=? AND owned=1", (eid,))
        users: dict[str, list] = {}
        for n in conn.execute("SELECT id, name FROM graph_nodes WHERE engagement_id=? AND ntype='User'", (eid,)):
            users.setdefault(n["name"].upper().partition("@")[0], []).append(n)
        for c in conn.execute("SELECT DISTINCT username, domain, protocol FROM credentials WHERE engagement_id=?",
                              (eid,)).fetchall():
            _mark_owned(conn, eid, c, users.get(_account(c)[0], []))


def get_graph_counts(conn, eid: int) -> dict:
    n = conn.execute(
        "SELECT count(*) c, coalesce(sum(owned),0) o, coalesce(sum(high_value),0) h "
        "FROM graph_nodes WHERE engagement_id=?", (eid,)).fetchone()
    e = conn.execute("SELECT count(*) c FROM graph_edges WHERE engagement_id=?", (eid,)).fetchone()
    return {"nodes": n["c"], "edges": e["c"], "owned": n["o"], "high_value": n["h"]}


def get_graph_edges(conn, eid: int) -> list[tuple[str, str, str]]:
    return [(r["src"], r["dst"], r["etype"])
            for r in conn.execute("SELECT src, dst, etype FROM graph_edges WHERE engagement_id=?", (eid,))]


def get_graph_names(conn, eid: int, flag: str) -> list[str]:
    assert flag in ("owned", "high_value")  # not user input — guards the f-string
    return [r["name"] for r in conn.execute(
        f"SELECT name FROM graph_nodes WHERE engagement_id=? AND {flag}=1 ORDER BY name", (eid,))]


def get_graph(conn, eid: int) -> dict:
    """Full graph for visualization: nodes (with flags) + edges."""
    nodes = [dict(r) for r in conn.execute(
        "SELECT name, ntype, high_value, owned FROM graph_nodes WHERE engagement_id=?", (eid,))]
    edges = [dict(r) for r in conn.execute(
        "SELECT src, dst, etype FROM graph_edges WHERE engagement_id=?", (eid,))]
    return {"nodes": nodes, "edges": edges}


# --- persistence cleanup register ---------------------------------------

def add_persistence(conn, eid: int, host: str | None, mechanism: str,
                    identifier: str | None, notes: str | None) -> int:
    with conn.transaction():
        cur = conn.execute(
            "INSERT INTO persistence(engagement_id, host, mechanism, identifier, notes) "
            "VALUES (?, ?, ?, ?, ?)", (eid, host, mechanism, identifier, notes))
        add_event(conn, eid, "INFO", f"persistence logged: {mechanism} on {host or 'n/a'} — PLANTED (needs cleanup)")
    return cur.lastrowid


def mark_persistence_removed(conn, eid: int, pid: int) -> bool:
    with conn.transaction():
        cur = conn.execute(
            "UPDATE persistence SET status='REMOVED', removed_at=datetime('now') "
            "WHERE id=? AND engagement_id=? AND status='PLANTED'", (pid, eid))
        if cur.rowcount:
            add_event(conn, eid, "INFO", f"persistence #{pid} marked REMOVED")
    return bool(cur.rowcount)


OVERDUE_HOURS = 24   # a PLANTED item older than this is flagged until removed


def get_persistence(conn, eid: int, overdue_hours: int = OVERDUE_HOURS) -> dict:
    rows = [dict(r) for r in conn.execute(
        "SELECT id, host, mechanism, identifier, notes, status, planted_at, removed_at, "
        "       (status='PLANTED' AND planted_at <= datetime('now', ?)) AS overdue "
        "FROM persistence WHERE engagement_id=? ORDER BY (status='REMOVED'), id DESC",
        (f"-{int(overdue_hours)} hours", eid))]
    outstanding = sum(1 for r in rows if r["status"] == "PLANTED")
    return {"items": rows, "outstanding": outstanding, "overdue": sum(r["overdue"] for r in rows)}


# --- reads for the UI ----------------------------------------------------

def get_workspace(conn, eid: int) -> dict:
    hosts = []
    for h in conn.execute("SELECT * FROM hosts WHERE engagement_id=? ORDER BY address", (eid,)):
        svcs = conn.execute(
            "SELECT port, proto, service, product, version FROM services WHERE host_id=? ORDER BY port",
            (h["id"],)).fetchall()
        hosts.append({
            "address": h["address"],
            "hostnames": json.loads(h["hostnames"]),
            "services": [dict(s) for s in svcs],
        })
    findings = [dict(r) for r in conn.execute(
        "SELECT tool, name, severity, host, detail, template FROM findings "
        "WHERE engagement_id=? ORDER BY "
        "  CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
        "                WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, id DESC",
        (eid,))]
    creds = [dict(r) for r in conn.execute(
        "SELECT username, domain, host, protocol, admin, tool FROM credentials "
        "WHERE engagement_id=? ORDER BY admin DESC, username", (eid,))]
    vulns = [dict(r) for r in conn.execute(
        "SELECT cve, cvss, title, host, service FROM vulnerabilities "
        "WHERE engagement_id=? ORDER BY cvss DESC NULLS LAST, cve", (eid,))]
    loot = [dict(r) for r in conn.execute(
        "SELECT name, host, kind, sha256, notes, created_at FROM loot "
        "WHERE engagement_id=? ORDER BY id DESC", (eid,))]
    endpoints = []
    for r in conn.execute("SELECT method, path, auth, params, source FROM endpoints "
                          "WHERE engagement_id=? ORDER BY path, method", (eid,)):
        d = dict(r)
        d["params"] = json.loads(d["params"])
        endpoints.append(d)
    return {"hosts": hosts, "findings": findings, "credentials": creds,
            "vulnerabilities": vulns, "loot": loot, "endpoints": endpoints}


def upsert_endpoint(conn, eid: int, ep: dict) -> None:
    """Insert an endpoint, or merge newly-found params into an existing one."""
    params = set(ep.get("params") or [])
    row = conn.execute("SELECT params FROM endpoints WHERE engagement_id=? AND method=? AND path=?",
                       (eid, ep["method"], ep["path"])).fetchone()
    if row:
        params |= set(json.loads(row["params"]))
        conn.execute("UPDATE endpoints SET auth=?, params=?, source=? "
                     "WHERE engagement_id=? AND method=? AND path=?",
                     (1 if ep.get("auth") else 0, json.dumps(sorted(params)), ep.get("source"),
                      eid, ep["method"], ep["path"]))
    else:
        conn.execute("INSERT INTO endpoints(engagement_id, method, path, auth, params, source) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     (eid, ep["method"], ep["path"], 1 if ep.get("auth") else 0,
                      json.dumps(sorted(params)), ep.get("source")))


def get_services(conn, eid: int) -> list[dict]:
    """Flat services with their host, for CVE correlation."""
    return [dict(r) for r in conn.execute(
        "SELECT h.address AS host, s.port, s.proto, s.service, s.product, s.version "
        "FROM services s JOIN hosts h ON h.id = s.host_id WHERE h.engagement_id=?", (eid,))]


def add_vulnerability(conn, eid: int, v: dict) -> None:
    """Store a CVE match. A second source without a score or title keeps the first one's."""
    new = (v.get("cvss"), v.get("title"), v.get("service"))
    if not conn.execute(  # UNIQUE never matches a missing host, so look for the row first
            "UPDATE vulnerabilities SET cvss=COALESCE(?, cvss), title=COALESCE(?, title), service=COALESCE(?, service) "
            "WHERE engagement_id=? AND cve=? AND host IS ?", (*new, eid, v["cve"], v.get("host"))).rowcount:
        conn.execute(
            """INSERT INTO vulnerabilities(cvss, title, service, engagement_id, cve, host)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(engagement_id, cve, host) DO NOTHING""", (*new, eid, v["cve"], v.get("host")))


def add_loot(conn, eid: int, name: str, host: str | None, kind: str | None,
             sha256: str | None, notes: str | None) -> int:
    cur = conn.execute(
        "INSERT INTO loot(engagement_id, name, host, kind, sha256, notes) VALUES (?, ?, ?, ?, ?, ?)",
        (eid, name, host, kind, sha256, notes))
    conn.commit()
    return cur.lastrowid


def get_timeline(conn, eid: int) -> list[dict]:
    rows = conn.execute(
        "SELECT kind, message, created_at FROM events WHERE engagement_id=? ORDER BY id DESC",
        (eid,))
    return [dict(r) for r in rows]
