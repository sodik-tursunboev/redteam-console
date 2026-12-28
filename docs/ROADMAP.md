# Red-Team Console — Tooling Roadmap

One plan for every tool we want in the console, mapped onto the same small
pattern. Work top-to-bottom by wave; each tool is roughly a weekend.

---

## How a tool plugs in (the pattern)

Every tool follows the exact shape already used by nmap / nuclei / ffuf / netexec /
SharpHound / certipy. Nothing about the architecture changes as we add tools.

1. **Pure parser** in `parsers.py`: raw tool output → list of plain dicts. No network, no DB.
2. **Sample file** in `backend/samples/`: saved real output, so it runs offline.
3. **One `TOOLS` entry** in `runner.py` (binary, argv builder, parser, sample, phase, `kind`) **or** an **ingest** function in `adgraph.py`-style glue for tools whose data is an exported file.
4. **One test** (`tests/test_*.py`, plain asserts) against the sample.
5. It inherits the scope gate, sample mode, workspace storage, timeline, graph and report **for free**.

**Two integration styles:**
- **Wrap (live)** — the console runs the binary and parses stdout/file. Scope-gated. `READ`/`WRITE`.
- **Ingest (import)** — the operator runs the tool themselves and uploads the export; the console parses it. Touches no target, so no scope gate. Most "advanced" tooling comes in this way.

**Risk classes** (already in the manifest model): `PASSIVE` · `READ` · `WRITE` (needs approval) · `INGEST` (import only).

---

## Workspace object types

| Object | State | Produced by |
|---|---|---|
| Host / Service | ✅ | nmap, masscan, httpx |
| Finding (severity) | ✅ | nuclei, ffuf, netexec, SharpHound, certipy, … |
| Credential (no secrets) | ✅ | netexec; planned: kerbrute, impacket, hashcat |
| Graph node / edge | ✅ | SharpHound, certipy |
| Attack path | ✅ | path-finder |
| Persistence item | ✅ | manual cleanup register |
| Vulnerability (CVE/CVSS) | ✅ | CVE correlator, Nessus, Trivy, grype |
| Loot / artifact (+ sha256) | ✅ | gowitness, Metasploit loot export, manual log with validated sha256 |
| Web endpoint / param | ✅ | OpenAPI import, arjun |
| **OSINT entity (email/domain)** | ⬜ | theHarvester, subfinder |

---

## Status legend
✅ built · 🔶 partial · ⬜ planned

---

## Phase 1 — Recon & OSINT  (PASSIVE / INGEST / READ)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| nmap | port/service scan | wrap | hosts/services | READ | ✅ |
| masscan | fast port sweep | wrap | hosts/services | READ | ✅ |
| httpx | HTTP probe + title/tech | wrap | findings | READ | ✅ |
| subfinder | subdomain enumeration | wrap | hosts (OSINT) | PASSIVE | ✅ |
| dnsx | DNS resolve | wrap | hosts | READ | ✅ |
| whatweb | tech fingerprint | wrap | findings | READ | ✅ |
| gowitness | screenshot web hosts | wrap | loot | READ | ✅ |
| amass / theHarvester / Shodan | deeper OSINT | wrap/ingest | hosts/OSINT | PASSIVE | ⬜ |
| theHarvester | emails/subdomains/names | wrap | OSINT entities | PASSIVE | ⬜ |
| Shodan / Censys | internet asset data | ingest (API) | hosts/services | PASSIVE | ⬜ |

## Phase 2 — Scanning & enumeration  (READ)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| nuclei | templated vuln checks | wrap | findings | READ | ✅ |
| nikto | web server issues | wrap | findings | READ | ✅ |
| enum4linux-ng | SMB/AD enumeration | wrap | findings | READ | ✅ |
| testssl | TLS configuration | wrap | findings | READ | ✅ |
| smbmap | share permissions | wrap | findings | READ | ✅ |
| snmp (onesixtyone) | SNMP enumeration | wrap | findings | READ | ✅ |
| nmap NSE | script scan | wrap | findings | READ | ⬜ |
| ssh-audit | SSH configuration (weak kex/cipher/mac/host-key + banner CVEs) | wrap | findings | READ | ✅ |

## Phase 3 — Web application  (READ / WRITE)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| ffuf | content discovery | wrap | findings | READ | ✅ |
| feroxbuster | recursive content discovery | wrap | findings | READ | ✅ |
| wpscan | WordPress audit | wrap | findings | READ | ✅ |
| sqlmap | SQL injection testing | wrap (sample-first) | findings | WRITE (approval) | ✅ |
| dalfox | XSS testing | wrap (sample-first) | findings | WRITE (approval) | ✅ |
| OpenAPI / Swagger import | API spec → endpoint model | ingest | web endpoints | INGEST | ✅ |
| arjun | HTTP parameter discovery | wrap | web endpoints (params) | READ | ✅ |
| Burp / ZAP export | proxy scan results | ingest | findings | INGEST | ✅ |

## Phase 4 — Vulnerability correlation  (INGEST / PASSIVE)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| Nessus / OpenVAS export | enterprise vuln scan | ingest (.nessus/XML) | vulnerabilities | INGEST | ✅ |
| CVE correlation (built-in map) | service version → known CVE/CVSS | local map | vulnerabilities | PASSIVE | ✅ |
| MITRE ATT&CK mapping | findings/edges/actions → techniques | local map | ATT&CK coverage | PASSIVE | ✅ |
| searchsploit / NVD enrichment | deeper CVE/exploit data | ingest (API/local DB) | enriched vulns | PASSIVE | ⬜ |

## Phase 5 — Credential attacks (Foothold)  (READ / WRITE / INGEST — authorized)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| netexec | credential validation (SMB/WinRM/SSH/LDAP/MSSQL) | wrap | credentials | WRITE (no approval step yet) | ✅ |
| kerbrute | AD password spray | wrap | credentials | WRITE (approval) | ✅ |
| impacket GetUserSPNs | Kerberoast (request tickets) | wrap | roastable findings | READ | ✅ |
| impacket GetNPUsers | AS-REP roast | wrap | roastable findings | READ | ✅ |
| impacket secretsdump | NTDS/SAM dump | ingest | credentials *(identity only, no hash)* | INGEST | ✅ |
| Responder log | captured NetNTLM | ingest | credentials *(identity only, no hash)* | INGEST | ✅ |
| hashcat potfile | offline crack results (count only, no plaintext) | ingest | finding | INGEST | ✅ |
| hydra | service login testing | wrap (sample-first) | credentials | WRITE | ⬜ |

## Phase 6 — AD / identity (Priv-esc / Lateral)  (INGEST)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| SharpHound ingest | AD collection → graph | ingest | nodes/edges | INGEST | ✅ |
| Sessions / RBCD / DCSync edges | derived attack edges | parser | edges + findings | INGEST | ✅ |
| certipy (ADCS ESC) | cert-template abuse | ingest | edges + findings | INGEST | 🔶 (ESC1; add ESC2/4/8) |
| ldapdomaindump | LDAP dump → enum + risky-account findings | ingest | findings | INGEST | ✅ |
| PingCastle | AD hygiene report | ingest | findings | INGEST | ✅ |
| BloodHound CE API | pull graph from BH CE | ingest (API) | nodes/edges | INGEST | ⬜ |
| GPO / SYSVOL (gpp) | Group Policy issues (cpassword) | ingest | findings/creds | INGEST | ⬜ |

## Phase 7 — Network / infrastructure  (INGEST / READ)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| Nessus/OpenVAS (shared w/ P4) | network vuln scan | ingest | vulnerabilities | INGEST | ⬜ |
| nmap vuln scripts | known-CVE checks | wrap | findings | READ | ⬜ |
| SSH / SNMP / SMB config review | from P2 enumerators | wrap | findings | READ | ⬜ |

## Phase 8 — Cloud & container  (INGEST)

| Tool | What it is | Style | Produces | Risk | Status |
|---|---|---|---|---|---|
| ScoutSuite | AWS/Azure/GCP posture | ingest (JSON) | cloud findings | INGEST | ✅ |
| Prowler | AWS/Azure benchmark | ingest | cloud findings | INGEST | ✅ |
| trivy | image / IaC scan | ingest | vulnerabilities | INGEST | ✅ |
| grype | SBOM / image scan | ingest | vulnerabilities | INGEST | ✅ |

## Phase 9 — Post-exploitation orchestration  (DOCUMENT — track, don't automate)

The console **tracks** operator-run sessions; it does not launch exploitation or
generate payloads. It reads each tool's own API/log for situational awareness.

| Tool | What it is | Style | Produces | Status |
|---|---|---|---|---|
| Metasploit loot export | loot references (content never extracted) | ingest (export) | loot | ✅ |
| Metasploit RPC (live pull) | same data, pulled over RPC | ingest (RPC) | loot, notes | ⬜ |
| Sliver / C2 session export | active session inventory | ingest (export) | session findings | ✅ |
| linpeas / winpeas output | local priv-esc enum results | ingest | findings | ✅ |

## Phase 10 — Persistence (DOCUMENT ONLY)

| Capability | What it is | Status |
|---|---|---|
| Cleanup register | log what was placed on a target, mark removed | ✅ |
| Categories + ATT&CK tag | classify each item | ⬜ |
| Cleanup reminders / overdue flag | PLANTED > 24h flagged in UI, status bar and report | ✅ |
| Register export in report | fail-safe: report warns if anything is unremoved | ✅ |

---

## Cross-cutting / platform work

| Area | Task | Status |
|---|---|---|
| Data | `vulnerabilities`, `loot`, `endpoints` done; `osint` entity table pending | 🔶 |
| Report | exec summary + CVSS roll-up + ATT&CK coverage + JSON/CSV export done; PDF/DOCX pending | 🔶 |
| Evidence | tamper-evident timeline hash chain + `/verify` (no secret key: compare the head hash with a report kept elsewhere); per-artefact sha256 on loot (validated at the API) | ✅ |
| AuthZ | platform login, RBAC, multi-user, per-engagement membership | ⬜ |
| Scope | CIDR gate, `!entry` exclusions (always win), approval workflow for WRITE tools | ✅ |
| UI | production operator console (phase rail, kill-chain strip, status bar, Phosphor icons) done; React migration + graph filters/pivoting pending | 🔶 |
| Ops | git repo + `.gitignore`, CI test suite, and a Docker lab (`targets/`: vulnapi + Juice Shop + DVWA) | ✅ |
| Scheduler | queue + background workers for long scans | ⬜ |

---

## Safety guardrails (do not drift)

- The console **orchestrates existing, authorized tools** and **records evidence**. It never writes exploits, implants, payloads, or detection-evasion code.
- **Everything is scope-gated or import-only.** Live tools fail closed; ingest tools touch no target.
- **No secrets at rest.** Credential objects store *which account works where*, never passwords or hashes. secretsdump/hashcat/Responder ingests record identities only.
- **WRITE tools** (sqlmap, hydra, dalfox, spray) require explicit approval and run sample-first by default.
- **Persistence is a logbook**, not a planter: it documents operator actions so they get cleaned up and the report flags anything left behind.
- Only ever point live tools at a lab you own or a system with written authorization.

---

## Build order (waves)

Each wave is a coherent, demoable increment. Rough size: S/M/L.

- **Wave A — finish current & harden** (S): verify Persist live; add `vulnerabilities` + `loot` tables; git repo + `.gitignore` + CI.
- **Wave B — recon breadth** (M): httpx, masscan, subfinder, dnsx, whatweb, gowitness (screenshots → loot). ✅ **done**
- **Wave C — enumeration** (M): nikto, enum4linux-ng, testssl, smbmap, snmp. ✅ **done**
- **Wave D — web app** (L): feroxbuster, wpscan, sqlmap, dalfox + **WRITE-approval workflow**; OpenAPI import, arjun, Burp/ZAP import, `endpoints` object. ✅ **done**
- **Wave E — vuln management** (M): Nessus import → `vulnerabilities`; CVSS risk roll-up; executive summary; MITRE ATT&CK coverage. ✅ **done**
- **Wave F — creds & AD depth** (L): kerbrute, GetUserSPNs/GetNPUsers, secretsdump + Responder (identity only), ldapdomaindump, PingCastle, hashcat potfile. ✅ **done** — BloodHound CE API and hydra are optional extras.
- **Wave G — cloud & container** (M): ScoutSuite, Prowler (→ findings), trivy (→ vulnerabilities). ✅ **done** (grype optional).
- **Wave H — reporting & platform** (L): JSON/CSV export, tamper-evident audit chain (`/verify`), Docker lab (`targets/`). 🔶 **partial** — PDF/DOCX export, RBAC/multi-user, React migration remain.
- **Wave I — post-ex orchestration** (M): Metasploit loot export, linpeas/winpeas, Sliver C2 session export (document only). ✅ **done** — live Metasploit RPC pull optional.
- **Wave J — hardening & coverage** (M): scope exclusions, persistence overdue flag, loot sha256, ssh-audit, grype. ✅ **done**

**Not built — needs a deliberate call, not just a weekend:** hydra (online password guessing), GPP `cpassword` (decrypts stored credentials — clashes with the no-secrets rule unless kept identity-only), searchsploit (exploit lookup), theHarvester (collects people's email addresses — needs a data-handling decision first).

**Recommended start:** Wave A (lock in what exists + version control), then Wave B.

---

## Current status snapshot (2026-12-04)

Built & tested: Waves A–J. Recon · enumeration (incl. ssh-audit) · web app · vuln management (correlator, Nessus, Trivy, grype) · foothold/creds (identity only) · AD graph + attack paths · post-exploitation (document-only ingests) · persistence cleanup register (overdue flag) · loot with sha256 · ATT&CK coverage · tamper-evident timeline · HTML/JSON/CSV report. Scope gate supports `!exclusions`.

**Next up (biggest remaining value):** PDF/DOCX report export · RBAC / multi-user · background scan queue · BloodHound CE API · certipy ESC2/4/8 · nmap NSE/vuln scripts · React migration with graph filters.
