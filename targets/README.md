# Lab targets

A small set of **intentionally vulnerable** targets so the console runs its tools
for real instead of in sample mode.

> **Authorised testing only.** Everything here is insecure by design. Run it on
> your own machine, keep it on localhost / an isolated network, and never expose
> it. This is the only kind of target you may point the console's live tools at
> (besides systems you have written permission to test).

## Start the lab

```bash
docker compose -f targets/docker-compose.yml up -d
```

| Target | URL | What it's for |
|---|---|---|
| **vulnapi** (bundled) | http://localhost:8000 | BOLA/IDOR demo API (see `vulnapi/`) |
| **OWASP Juice Shop** | http://localhost:3000 | broad web-app target (httpx, ffuf, nuclei, nikto, ZAP) |
| **DVWA** | http://localhost:8080 | classic web vulns (SQLi, XSS — sqlmap, dalfox) |

Heavier labs have their own compose files — clone and run them alongside:
- **OWASP crAPI** (API security) — `github.com/OWASP/crAPI`
- **GOAD** (Active Directory) — `github.com/Orange-Cyberdefense/GOAD`, then feed
  SharpHound/certipy/secretsdump output into the console's AD imports.

## Live workflow with the console

1. Start the lab (above) and the console on another port, because vulnapi uses 8000:
   `cd backend && uvicorn app:app --port 8099`.
2. Create an engagement; scope it to the lab, e.g. `127.0.0.1`, `localhost`, `*.localhost`.
3. **Untick "sample"** and run tools against the lab hosts — e.g. `httpx` / `ffuf`
   / `nuclei` on `http://localhost:3000`, `nikto` on `localhost:8080`.
4. For the tools marked ⚠ (`sqlmap`, `dalfox`, `netexec`, `kerbrute`) tick **"approve live"** — they
   change target state, so the console gates them.
5. Import the vulnapi's live spec: fetch `http://localhost:8000/openapi.json` and
   paste it into **Import OpenAPI** (or POST it to `/api/engagements/<id>/ingest`
   with `{"kind":"openapi","content":"<spec>"}`) → its endpoints appear.

## The bundled vulnapi (`vulnapi/`)

A tiny FastAPI app with broken object-level authorization: `GET /api/users/{id}`
and `GET /api/orders/{id}` return **any** object with no ownership check. Each
order holds a canary (`CANARY-ALICE-101`, `CANARY-BOB-102`), so reading another
user's order is unambiguous — the exact pattern the console's authorization
analysis looks for.

Run it directly (no Docker):

```bash
cd targets/vulnapi && uvicorn app:app --port 8000
# prove the BOLA:  curl http://localhost:8000/api/orders/102   # returns bob's canary
```
