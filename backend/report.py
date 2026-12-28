"""Render an engagement to a standalone, printable HTML report.

Pure function: takes the same dicts the API already returns and emits one
self-contained HTML string (no external CSS/JS), so it prints cleanly to PDF.
Everything from the workspace is escaped — a report gets shared, so a hostile
service name or path must never inject markup.
"""
from __future__ import annotations

import html

# only these tools logged in with the account. The others found its hash, or saw it log in somewhere
_PROVED_BY = {"netexec", "kerbrute"}
_SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
_SEV_COLOR = {"critical": "#b11", "high": "#c33", "medium": "#b80",
              "low": "#06c", "info": "#666", "unknown": "#666"}


def render_html(eng: dict, ws: dict, timeline: list[dict], generated_at: str,
                attack_paths: list[dict] | None = None, persistence: dict | None = None,
                techniques: list[dict] | None = None, audit: dict | None = None,
                intel: dict | None = None, unnamed: int = 0) -> str:
    e = html.escape
    name = e(eng["name"])
    scope = ", ".join(e(s) for s in eng["scope"]) or "—"

    counts = {k: 0 for k in _SEV_ORDER}
    for f in ws["findings"]:
        counts[f.get("severity") or "unknown"] = counts.get(f.get("severity") or "unknown", 0) + 1
    summary = " ".join(
        f'<span class="chip" style="background:{_SEV_COLOR[k]}">{counts[k]} {k}</span>'
        for k in _SEV_ORDER if counts.get(k))

    host_rows = []
    for h in ws["hosts"]:
        names = " ".join(f"<em>{e(n)}</em>" for n in h["hostnames"])
        svcs = "".join(
            f"<tr><td>{e(str(s['port']))}/{e(s['proto'])}</td><td>{e(s.get('service') or '')}</td>"
            f"<td>{e(' '.join(x for x in [s.get('product'), s.get('version')] if x))}</td></tr>"
            for s in h["services"]) or '<tr><td colspan="3"><i>no open ports</i></td></tr>'
        host_rows.append(
            f'<h3>{e(h["address"])} {names}</h3>'
            f'<table><tr><th>port</th><th>service</th><th>product</th></tr>{svcs}</table>')
    hosts_html = "".join(host_rows) or "<p><i>No hosts discovered.</i></p>"

    fsorted = sorted(ws["findings"], key=lambda f: _SEV_ORDER.index(f.get("severity") or "unknown")
                     if (f.get("severity") or "unknown") in _SEV_ORDER else 9)
    finding_rows = "".join(
        f'<tr><td><b style="color:{_SEV_COLOR.get(f.get("severity"), "#666")}">{e(f.get("severity") or "")}</b></td>'
        f'<td>{e(f.get("name") or f.get("template") or "")}</td><td>{e(f.get("tool") or "")}</td>'
        f'<td>{e(f.get("host") or "")}</td><td class="mono">{e(f.get("detail") or "")}</td></tr>'
        for f in fsorted) or '<tr><td colspan="5"><i>No findings.</i></td></tr>'

    vuln_rows = "".join(
        f'<tr><td class="mono">{e(v["cve"])}</td>'
        f'<td><b style="color:{"#b11" if (v.get("cvss") or 0) >= 9 else "#c33" if (v.get("cvss") or 0) >= 7 else "#b80"}">'
        f'{e(str(v.get("cvss") if v.get("cvss") is not None else ""))}</b></td>'
        f'<td>{e(v.get("title") or "")}</td><td>{e(v.get("host") or "")}</td>'
        f'<td class="mono">{e(v.get("service") or "")}</td></tr>'
        for v in ws.get("vulnerabilities", []))
    vulns_html = (f'<table><tr><th>CVE</th><th>CVSS</th><th>title</th><th>host</th><th>service</th></tr>'
                  f'{vuln_rows}</table>' if ws.get("vulnerabilities") else "<p><i>None correlated.</i></p>")

    loot_rows = "".join(
        f'<tr><td>{e(l.get("name") or "")}</td><td>{e(l.get("host") or "")}</td>'
        f'<td>{e(l.get("kind") or "")}</td><td class="mono">{e(l.get("sha256") or "")}</td></tr>'
        for l in ws.get("loot", []))
    loot_html = (f'<table><tr><th>artefact</th><th>host</th><th>kind</th><th>sha256</th></tr>{loot_rows}</table>'
                 if ws.get("loot") else "<p><i>None.</i></p>")

    ep_rows = "".join(
        f'<tr><td class="mono">{e(ep.get("method") or "")}</td><td class="mono">{e(ep.get("path") or "")}</td>'
        f'<td>{"auth" if ep.get("auth") else "—"}</td><td class="mono">{e(", ".join(ep.get("params") or []))}</td>'
        f'<td>{e(ep.get("source") or "")}</td></tr>'
        for ep in ws.get("endpoints", []))
    endpoints_html = (f'<table><tr><th>method</th><th>path</th><th>auth</th><th>params</th><th>source</th></tr>'
                      f'{ep_rows}</table>' if ws.get("endpoints") else "<p><i>None.</i></p>")

    creds = ws.get("credentials", [])
    proved = sum(1 for c in creds if c.get("tool") in _PROVED_BY)

    def access(c) -> str:
        if c.get("tool") in _PROVED_BY:
            return "ADMIN" if c.get("admin") else "valid"
        return "captured, not tested" if c.get("tool") == "responder" else "dumped, not tested"

    cred_rows = "".join(
        f'<tr><td class="mono">{e(((c.get("domain") + chr(92)) if c.get("domain") else "") + c["username"])}</td>'
        f'<td>{e(c.get("host") or "")}</td><td>{e(c.get("protocol") or "")}</td>'
        f'<td><b style="color:{"#b11" if c.get("admin") else "#06c"}">'
        f'{access(c)}</b></td><td>{e(c.get("tool") or "")}</td></tr>'
        for c in creds)
    creds_html = (f'<table><tr><th>credential</th><th>host</th><th>proto</th>'
                  f'<th>access</th><th>via</th></tr>{cred_rows}</table>'
                  if cred_rows else "<p><i>No credentials.</i></p>")

    path_rows = []
    for p in (attack_paths or []):
        parts = []
        for i, x in enumerate(p["path"]):
            parts.append(f"<b>{e(x)}</b>" if i % 2 == 0
                         else f' <span style="color:#b11">&mdash;{e(x)}&rarr;</span> ')
        path_rows.append(f'<div class="ev" style="border-color:#b11">{"".join(parts)} '
                         f'<span class="muted">({p["length"]} hops)</span></div>')
    paths_html = "".join(path_rows) or (
        "<p><i>No attack paths from owned principals. Ingest AD data and validate "
        "credentials to populate this.</i></p>")
    if unnamed:
        paths_html += (f"<p><b>This may be incomplete:</b> {unnamed} linked AD object(s) are missing in the "
                       "imported files, so a path through them is not shown.</p>")

    persistence = persistence or {"items": [], "outstanding": 0}
    outstanding = persistence["outstanding"]
    overdue = persistence.get("overdue", 0)
    cleanup_banner = (
        f'<p style="background:#b11;color:#fff;padding:8px 12px;border-radius:6px"><b>⚠ '
        f'{outstanding} item(s) still PLANTED — remove before closing the engagement.'
        f'{f" {overdue} OVERDUE (planted over 24h ago)." if overdue else ""}</b></p>'
        if outstanding else
        '<p style="background:#2a7;color:#fff;padding:8px 12px;border-radius:6px">'
        '<b>✓ All logged items removed.</b></p>' if persistence["items"] else "")
    p_rows = "".join(
        f'<tr><td><b style="color:{"#b11" if it["status"]=="PLANTED" else "#2a7"}">{e(it["status"])}'
        f'{" · OVERDUE" if it.get("overdue") else ""}</b></td>'
        f'<td>{e(it.get("mechanism") or "")}</td><td>{e(it.get("host") or "")}</td>'
        f'<td class="mono">{e(it.get("identifier") or "")}</td>'
        f'<td class="muted">{e(it.get("removed_at") or it.get("planted_at") or "")}</td></tr>'
        for it in persistence["items"])
    persistence_html = (f'{cleanup_banner}<table><tr><th>status</th><th>mechanism</th><th>host</th>'
                        f'<th>identifier</th><th>when</th></tr>{p_rows}</table>'
                        if persistence["items"] else "<p><i>Nothing logged.</i></p>")

    # executive summary + CVSS risk roll-up
    fsev = {}
    for f in ws.get("findings", []):
        k = f.get("severity") or "info"
        fsev[k] = fsev.get(k, 0) + 1
    vulns = ws.get("vulnerabilities", [])
    crit_v = sum(1 for v in vulns if (v.get("cvss") or 0) >= 9)
    high_v = sum(1 for v in vulns if 7 <= (v.get("cvss") or 0) < 9)
    med_v = sum(1 for v in vulns if 4 <= (v.get("cvss") or 0) < 7)
    npaths = len(attack_paths or [])
    looked = any(ws.get(k) for k in ("hosts", "findings", "vulnerabilities", "endpoints", "credentials"))
    rating = ("Critical" if fsev.get("critical") or crit_v or npaths
              else "High" if fsev.get("high") or high_v
              else "Medium" if fsev.get("medium") or med_v else "Low" if looked else "Not assessed")
    rcolor = {"Critical": "#b11", "High": "#c33", "Medium": "#b80", "Low": "#06c", "Not assessed": "#666"}[rating]
    exec_html = (
        f'<p><span style="background:{rcolor};color:#fff;padding:3px 12px;border-radius:6px;font-weight:bold">'
        f'Overall risk: {rating}</span></p><ul>'
        f'<li><b>{fsev.get("critical", 0)}</b> critical / <b>{fsev.get("high", 0)}</b> high findings '
        f'({sum(fsev.values())} total)</li>'
        f'<li><b>{crit_v}</b> critical-CVSS vulnerabilities, <b>{len(vulns)}</b> total</li>'
        f'<li><b>{npaths}</b> attack path(s) to high-value targets</li>'
        f'<li><b>{proved}</b> validated credential(s), <b>{len(creds) - proved}</b> captured or dumped</li>'
        f'<li><b>{len(techniques or [])}</b> MITRE ATT&amp;CK technique(s) observed</li></ul>')

    # correlated next moves (the intelligence layer), highest priority first
    moves = (intel or {}).get("moves", [])
    move_rows = "".join(
        f'<tr><td><b style="color:{_SEV_COLOR.get(m.get("severity"), "#666")}">{m.get("priority")}</b></td>'
        f'<td><b>{e(m.get("title") or "")}</b><br><span class="muted">{e(m.get("rationale") or "")}</span>'
        f'<br><span class="mono">&rarr; {e(m.get("action") or "")}</span></td>'
        f'<td class="mono">{e((m.get("attack") or {}).get("id") or "")}</td></tr>'
        for m in moves[:12])
    intel_html = (
        f'<p><b>Posture: <span style="color:{rcolor}">{e((intel or {}).get("summary", {}).get("posture", ""))}</span></b> '
        f'— {len(moves)} recommended move(s), evidence-correlated across tools.</p>'
        f'<table><tr><th>prio</th><th>recommended move &amp; rationale</th><th>ATT&amp;CK</th></tr>{move_rows}</table>'
        if moves else "")

    tech_rows = "".join(
        f'<tr><td>{e(t["tactic"])}</td><td class="mono">{e(t["id"])}</td><td>{e(t["name"])}</td>'
        f'<td>{t["count"]}</td></tr>' for t in (techniques or []))
    attack_html = (f'<table><tr><th>tactic</th><th>technique</th><th>name</th><th>evidence</th></tr>'
                   f'{tech_rows}</table>' if techniques else "<p><i>None mapped.</i></p>")

    timeline_rows = "".join(
        f'<div class="ev"><b>{e(t["kind"])}</b> {e(t["message"])} <span class="muted">{e(t["created_at"])}</span></div>'
        for t in timeline) or "<p><i>No activity.</i></p>"

    # Demo data is stored next to real results, so its place is at the top and not only in the timeline
    demo = [t["message"] for t in timeline if "(sample)" in t["message"]]
    sample_banner = (
        '<p style="background:#b11;color:#fff;padding:8px 12px;border-radius:6px"><b>This engagement contains '
        f'bundled demo data ({len(demo)} sample run(s) or import(s), marked "(sample)" in the timeline). '
        'It is not from a target. Do not hand this report over as evidence.</b></p>' if demo else "")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{name} — Engagement Report</title>
<style>
  body {{ font: 14px/1.5 -apple-system, Segoe UI, Arial, sans-serif; color: #1a1a1a;
         max-width: 900px; margin: 40px auto; padding: 0 20px; }}
  h1 {{ margin-bottom: 2px; }} h2 {{ border-bottom: 2px solid #eee; padding-bottom: 4px; margin-top: 32px; }}
  h3 {{ margin: 18px 0 4px; font-family: ui-monospace, Consolas, monospace; }}
  .meta {{ color: #666; margin-bottom: 20px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 6px 0 14px; }}
  th, td {{ text-align: left; padding: 5px 8px; border-bottom: 1px solid #eee; }}
  th {{ color: #666; font-weight: 600; font-size: 12px; text-transform: uppercase; }}
  .chip {{ color: #fff; padding: 2px 9px; border-radius: 10px; font-size: 12px; margin-right: 4px; }}
  .mono, .ev {{ font-family: ui-monospace, Consolas, monospace; font-size: 13px; }}
  .ev {{ border-left: 3px solid #ddd; padding: 2px 10px; margin: 2px 0; }}
  .muted {{ color: #999; }}
  footer {{ margin-top: 40px; color: #999; font-size: 12px; border-top: 1px solid #eee; padding-top: 10px; }}
  @media print {{ body {{ margin: 0; }} }}
</style></head><body>
<h1>{name}</h1>
<div class="meta">Engagement #{eng["id"]} · generated {e(generated_at)}<br>
  <b>Scope:</b> {scope}</div>
{sample_banner}
<h2>Executive summary</h2>
{exec_html}
<p>{summary or ""}</p>
{f'<h2>Recommended next moves</h2><p class="muted">Correlated across tools by the console; leads to validate, not confirmed exploitation.</p>{intel_html}' if intel_html else ""}
<h2>Hosts &amp; Services</h2>
{hosts_html}
<h2>Findings</h2>
<table><tr><th>severity</th><th>finding</th><th>tool</th><th>host</th><th>where</th></tr>{finding_rows}</table>
<h2>Vulnerabilities (known CVEs)</h2>
{vulns_html}
<h2>Loot</h2>
{loot_html}
<h2>Web endpoints</h2>
{endpoints_html}
<h2>Credentials</h2>
<p class="muted">Passwords are never stored — only the account, where it came from, and whether a login was proven.</p>
{creds_html}
<h2>AD attack paths</h2>
<p class="muted">Shortest route from an owned principal to a high-value target.</p>
{paths_html}
<h2>Persistence cleanup</h2>
<p class="muted">Everything placed on a target during the engagement, and whether it was removed.</p>
{persistence_html}
<h2>MITRE ATT&amp;CK coverage</h2>
<p class="muted">Techniques observed across findings, AD attack edges and recorded actions.</p>
{attack_html}
<h2>Activity timeline</h2>
{timeline_rows}
<footer>Red-Team Console — authorised engagement evidence. Findings are leads; validate before reporting as confirmed.
{(f'<br>Timeline integrity: {"&#10003; VERIFIED" if audit.get("ok") else "&#10007; BROKEN at event " + str(audit.get("broken_at"))} · '
  f'{audit.get("length", 0)} events · head {e((audit.get("head") or "")[:16])}') if audit else ""}</footer>
</body></html>"""
