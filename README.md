# Red-Team Console

**An operator console that runs a whole authorized engagement from one app** — it
wraps the standard offensive-security tools, feeds everything they find into **one
workspace, one identity graph and one tamper-evident timeline**, gates every live
action behind a **scope check that fails closed**, and then *reasons over the whole
picture* to tell the operator what to do next.

It is deliberately **not** another button-board around `nmap`. The point is the
layer on top: correlation, evidence, attack-path analysis and prioritised next
moves.

> [!WARNING]
> **Authorized use only.** Point the live tools at a system **only** if you own it
> or hold **written permission** to test it. A ready-made local lab lives in
> [`targets/`](targets/README.md) (vulnerable API + Juice Shop + DVWA via Docker) —
> use that. Unauthorised scanning or access is a crime in most countries
> (e.g. in Poland, art. 267 k.k.). This tool **orchestrates existing, legal tools
> and records evidence; it ships no exploits, implants, payloads or evasion code.**

<p align="center">
  <img src="docs/screenshots/overview.jpg" alt="Operator dashboard" width="90%">
</p>

---

## Why it's different

Most "pentest GUIs" are a list of tools. This one treats a tool's output as *input
to analysis*:

- **One workspace.** nmap, nuclei, netexec, SharpHound, certipy, ScoutSuite and
  ~40 others all write into the same hosts / services / findings / credentials /
  vulnerabilities / endpoints / loot / AD-graph model.
- **A reasoning engine ("Intel"), not a dashboard.** It reads the entire workspace
  and produces a ranked list of **evidence-cited next moves** — e.g. *"validated SMB
  admin credential + 4 other hosts expose SMB → spray for lateral movement"* — plus
  per-host risk scoring and the **blast radius** of every owned principal.
- **A local AI pentester (optional).** A small local model (via Ollama, 4 GB-VRAM
  friendly) answers questions **grounded on this engagement's real evidence** — so a
  3B model stays honest instead of hallucinating. It advises and cites; it never
  fires a tool and never writes exploit code. Your data never leaves the machine:
  only a model on a loopback address is used, without a proxy, and Ollama's cloud
  models are refused.
- **Evidence you can defend.** A **tamper-evident, hash-chained timeline** (with a
  `verify` check), optional **SHA-256 on captured loot**, and a printable report
  that separates confirmed findings from unverified leads.

<p align="center">
  <img src="docs/screenshots/intel.jpg" alt="Intel engine — prioritised next moves" width="90%">
</p>

## The kill chain, in one app

| Phase | What it does |
|---|---|
| **Recon / Enum** | nmap · masscan · subfinder · dnsx · httpx · whatweb · nuclei · ffuf · gowitness · nikto · enum4linux-ng · testssl · smbmap · snmp · **ssh-audit** |
| **Web app** | feroxbuster · wpscan · arjun · sqlmap · dalfox *(write tests — approval-gated)* · OpenAPI & ZAP/Burp import → endpoint model |
| **Vulnerabilities** | built-in CVE correlator over discovered service versions · Nessus · Trivy · **grype** · ScoutSuite · Prowler import |
| **Foothold** | netexec credential testing · kerbrute spray · Kerberoast / AS-REP · secretsdump / Responder / hashcat import — **identity only, no secrets stored** |
| **Identity / AD** | SharpHound + certipy (ADCS/ESC) ingest → identity graph · ACL / session / RBCD / DCSync edges · BFS **attack paths** owned → high-value |
| **Post-exploitation** | linpeas/winpeas · Sliver C2 session export · Metasploit loot — **document only**, never launches exploitation |
| **Persistence** | a cleanup **logbook** (not a planter) with an **overdue flag**; the report warns while anything is left on a target |
| **Report** | printable HTML (→ PDF), JSON & CSV export, MITRE ATT&CK coverage, exec summary, audit head hash |

<p align="center">
  <img src="docs/screenshots/graph.jpg" alt="AD identity graph and attack paths" width="90%">
</p>

## Safety model (the part that makes it legitimate)

- **Scope gate, fail-closed.** No scope, no target, or an out-of-scope / `!excluded`
  host → refused and logged as `BLOCKED` ([`backend/scope.py`](backend/scope.py)).
  Exclusions always win.
- **The tool gets exactly what was checked.** A target is one host, one `http(s)` URL or
  one IP range. It is parsed strictly and rebuilt before the check, so lists, logins and
  look-alike hosts are refused. A range must be fully in scope and hold no excluded address.
- **Every scope entry must be understood.** An IP, `10.0.0.0/24`, `10.0.0.1-20`, a hostname
  or `*.example.com`, with `!` in front to exclude. Anything else is rejected when the
  engagement is created.
- **Hostnames are looked up before a live run.** If the scope excludes addresses and the name
  points to one of them, or does not resolve, the run is refused. The tool looks the name up
  again itself, so a DNS record that changes in between is not caught. Excluding a hostname
  does not exclude its IP: list both.
- **No login, this computer only.** The console refuses requests from other machines and from
  other websites. To use it from elsewhere, open an SSH tunnel.
- **Redirects are not followed to another host**, except by gowitness, which is a browser.
- **nuclei runs without its public callback servers** (`-ni`), so a client's address is not sent
  to them. Bugs that only show in such a callback are therefore not found.
- **One exception to the scope gate:** subfinder asks public sources only and never contacts
  the target, so its domain is not checked.
- **What Verify shows.** Every event is hashed together with the one before it, so an event
  that was edited, removed (also at the end), inserted or moved is found. The chain holds no
  secret: someone who can write to the database file can rebuild all of it. Keep a report
  somewhere else; it prints the number of events and the start of the head hash.
- **The workspace file is not encrypted.** `backend/redteam.db` (or the path in `RTC_DB`) names
  hosts, accounts and weaknesses. On Linux and macOS only its owner can read it; on Windows it
  has the permissions of its folder. There is no delete button: to remove the client's data,
  delete the file.
- **No secrets at rest.** Credential objects record *which account works where* —
  never a password or hash. secretsdump / Responder / hashcat imports store
  identities and counts only.
- **Write and login tests are approval-gated.** sqlmap / dalfox / netexec / kerbrute spray run
  sample-first and need an explicit approval for each live run.
- **Ingest touches nothing.** AD / cloud / post-ex imports parse operator-exported
  files, so they have no scope gate — and no target contact.
- **Orchestrate, don't exploit.** No exploit, implant, payload or evasion code lives
  in this repo.

## Run it

```bash
python -m pip install -r requirements.txt
cd backend
uvicorn app:app            # open http://127.0.0.1:8000
# if port 8000 is taken:  uvicorn app:app --port 8099
```

**Sample mode (default):** every tool ships saved output in `backend/samples/`, so
the whole console demos **end-to-end offline with no tools installed** (great on
Windows). Untick *sample* on a Kali box to run the real binaries; if a
tool is missing, the run fails and never stores demo data in its place.

### 90-second demo
1. **New engagement** → scope `10.10.10.0/24`, `*.acme.test`, and an exclusion `!10.10.10.1`.
2. **Recon →** run `nmap` on `10.10.10.5` and accept the demo-data question → 2 hosts, 4 services. The page and the report now carry a demo-data banner.
3. Run `nuclei` on `http://web.acme.test` and `netexec` on `10.10.10.5` → a critical finding and a validated admin credential.
4. **Identity / AD →** *SharpHound*, then *ADCS* → the graph draws and attack paths appear (ACL, RBCD direct-DC takeover, DCSync, ESC1).
5. **Intel →** the console ranks your next moves, scores host risk, and shows each owned principal's blast radius.
6. **Post-exploitation →** import linpeas / a Sliver session / MSF loot.
7. Try `nmap` on `8.8.8.8` → **refused**, logged BLOCKED.
8. **Report** → a printable HTML report; **Verify** checks the timeline's hash chain.
9. *(Optional)* **AI Pentester →** with [Ollama](https://ollama.com) running and `ollama pull qwen2.5:3b`, ask *"what's my fastest path to Domain Admin?"* — grounded on the real workspace.

## Tests

No framework — plain `assert` files, run offline against the samples:

```bash
cd backend
for t in tests/test_*.py; do python "$t" || break; done
```

Security-critical paths (scope gate, approvals, tamper-evident audit, no-secrets,
the intel correlation engine, the AI grounding + safety prompt) each have a named test.

## Architecture

```
backend/
  scope.py        # fail-closed scope gate (+ !exclusions)        <- security-critical
  parsers.py      # tool output -> dicts (pure, tested vs samples/)
  runner.py       # scope-checked subprocess wrapper, or sample replay
  db.py           # sqlite workspace, AD graph, tamper-evident timeline
  adgraph.py / attackpaths.py   # SharpHound/certipy ingest + BFS attack paths
  vulnmap.py / credimport.py / webimport.py / postex.py   # importers
  intel.py        # the reasoning layer: next moves, host risk, blast radius
  aipentester.py  # local-LLM advisor, grounded on the workspace (Ollama)
  report.py / attack_map.py      # HTML report + MITRE ATT&CK mapping
  app.py          # FastAPI endpoints
  samples/ tests/ # offline demo data + plain-assert tests
web/index.html    # single-file operator UI (tactical console, Phosphor icons)
targets/          # Docker lab: vulnerable API + Juice Shop + DVWA
docs/ROADMAP.md   # ~45 tools across 10 phases; what's built and what's next
```

**Adding a tool** is one pattern: a pure parser + a sample + a test, then one entry
in `runner.py` (live) or one importer function (ingest). It inherits the scope gate,
storage, timeline, graph, report and intel analysis for free.

## Stack

Python · FastAPI · stdlib `sqlite3` · single-file vanilla-JS UI · **three.js /
3d-force-graph** for the 3D identity graph (vendored, offline) · Ollama for the
optional local AI · Docker for the lab · GitHub Actions CI.

## License

[MIT](LICENSE) © Sodik Tursunboev
