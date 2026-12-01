# Red-Team Console

An operator console that runs a whole engagement from one app: it wraps the
standard Kali tools, feeds everything they find into **one workspace** (hosts,
services, findings) and **one timeline**, and gates every action behind a
**scope check** so nothing off-target ever gets touched.

Working now: **Recon**, **Foothold**, and **AD attack-path analysis**
(priv-esc / lateral). Later phases (persist → more tools) add to the same model;
the architecture doesn't change. The **Persist** phase will be a cleanup/evidence
register — track what was planted so it gets removed and reported — not an
auto-backdoor planter.

AD ingest is pure analysis of data you exported (SharpHound) — it touches no
targets, so no scope gate applies there. Credentials validated in the Foothold
phase are marked **owned** in the graph and become the start points for attack
paths to high-value targets like Domain Admins.

## Status

| Part | State |
|---|---|
| Engagement + scope gate | ✅ working, tested |
| nmap wrapper (hosts/services) | ✅ working, tested |
| nuclei wrapper (findings) | ✅ working, tested |
| ffuf wrapper (content discovery) | ✅ working, tested |
| netexec wrapper — Foothold / credential testing | ✅ working, tested |
| Credentials asset (passwords never stored) | ✅ working, tested |
| SharpHound/BloodHound ingest → identity graph | ✅ working, tested |
| Attack paths — route to each high-value target | ✅ working, tested |
| Edges: ACL, session, RBCD, DCSync, ADCS/ESC1 | ✅ working, tested |
| Kerberoast / DCSync / RBCD findings | ✅ working, tested |
| Interactive AD graph (Cytoscape, offline) | ✅ working |
| Workspace + timeline + single-file UI | ✅ working |
| HTML report export (printable → PDF) | ✅ working, tested |
| React UI, persist register | ⬜ next |

The UI in `web/index.html` is a throwaway single page that proves the API.
A React front end replaces it once the screens are settled.

## Safety — read this

- **Only run this against systems you own or have written permission to test.**
  A ready-made local lab lives in [`targets/`](targets/README.md) (bundled
  vulnerable API + Juice Shop + DVWA via Docker). Unauthorised scanning is illegal.
- Every run is checked against the engagement's scope and **fails closed** — no
  scope, no target, out-of-scope host → refused and logged (`backend/scope.py`).
- The console **orchestrates existing, legal tools**. It ships no exploits or
  implants.

## Run it

```bash
python -m pip install -r requirements.txt
cd backend
uvicorn app:app --reload
# open http://127.0.0.1:8000
```

**Sample mode:** if nmap/nuclei aren't installed (e.g. on Windows), tick the
"sample" box and runs replay saved output from `backend/samples/` — so the
console demos end-to-end offline. Untick it on Kali to run the real tools.

### Demo
1. Create an engagement, scope `10.10.10.0/24` and `*.acme.test`.
2. Run `nmap` on `10.10.10.5` (sample on) → 2 hosts, 4 services appear.
3. Run `nuclei` on `http://web.acme.test` (sample on) → a critical finding appears.
4. Run `ffuf` on `http://web.acme.test` (sample on) → discovered paths appear.
5. Run `netexec` on `10.10.10.12` (sample on) → validated credentials appear (alice = ADMIN).
6. Click **Load sample AD ↓** → the graph draws; several attack paths appear (ACL, session, **RBCD** direct DC takeover, **DCSync**), plus **Kerberoast / DCSync / RBCD** findings.
7. Click **Load ADCS ↓** → an ESC1 edge shortens Alice's path to 2 hops and redraws the graph.
8. Try `nmap` on `8.8.8.8` → **refused**, logged on the timeline as BLOCKED.
9. Click **Report ↗** → a printable HTML report opens (print → Save as PDF).

## Tests

No framework needed — plain asserts:

```bash
cd backend
python tests/test_scope.py
python tests/test_parsers.py
python tests/test_report.py
python tests/test_attackpaths.py
python tests/test_adgraph.py
python tests/test_smoke.py
```

## Layout

```
backend/
  scope.py      # the scope gate (security-critical) + its test
  parsers.py    # tool output -> dicts (pure, tested against samples/)
  db.py         # sqlite workspace store (incl. AD graph tables)
  runner.py     # scope-checked subprocess wrapper + sample fallback
  attackpaths.py# BFS: owned principal -> high-value target (pure)
  adgraph.py    # SharpHound + certipy ingest, attack-path glue
  app.py        # FastAPI endpoints
web/vendor/     # cytoscape.min.js (vendored — graph renders offline)
  samples/      # saved tool output for offline demo + tests
  tests/
web/index.html  # throwaway UI (React later)
```

## Adding a tool (the pattern)

1. Write a pure parser in `parsers.py` (raw output → dicts) + a sample + a test.
2. Add an entry to `TOOLS` in `runner.py` (binary, argv builder, parser, sample).
That's it — it inherits the scope gate, storage, and timeline for free.
