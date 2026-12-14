"""Localhost-only, read-only web viewer for ForensiX data (stdlib only).

`forensix serve` renders a real web-app-style console — sidebar navigation,
KPI cards, status pills, semantic tables — straight from the local SQLite
database file. No Streamlit, no CDN/fonts, no JavaScript framework: one
self-contained HTML/CSS design system (docs/FRONTEND_UPGRADE.md), GET-only,
loopback-only unless the operator explicitly allows network binding.

Design thesis (from the GitHub frontend-skill research): a dark
"evidence-locker console" — utility-first product UI (PracticalSwan),
token-first system (Anthropic frontend-design / dembrandt), WCAG-AA gates
(UI-UX-Pro-Max / ui-ux-design checklists): visible focus, labelled search,
44px targets, reduced-motion support, meaningful empty states.
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core import case_manager, chain_of_custody, duplicate_detector, evidence_manager, search_engine, timeline_engine
from core.metadata_engine import grouped_metadata
from database import db

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}

# --- Design tokens (single source of truth, mirrored in the Streamlit theme)
_CSS = """
:root{
  --bg:#0b1420; --panel:#101c2b; --panel-2:#142334; --line:#22364b;
  --text:#dbe7f2; --muted:#93a9c0; --accent:#38bdf8; --accent-ink:#7dd3fc;
  --green:#4ade80; --green-bg:rgba(34,197,94,.13);
  --amber:#fbbf24; --amber-bg:rgba(245,158,11,.12);
  --red:#f87171; --red-bg:rgba(239,68,68,.13);
  --radius:12px; --radius-sm:8px;
  --font:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
  --mono:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:var(--font);color:var(--text);background:
  radial-gradient(1100px 480px at 12% -10%,rgba(37,99,235,.14),transparent 60%),
  radial-gradient(900px 420px at 95% 0%,rgba(56,189,248,.08),transparent 55%),var(--bg);
  line-height:1.5;-webkit-font-smoothing:antialiased}
::selection{background:rgba(56,189,248,.35)}
a{color:var(--accent-ink);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}
.skip-link{position:absolute;left:-9999px;top:0;background:var(--accent);color:#082f49;
  padding:8px 16px;z-index:20;font-weight:700}
.skip-link:focus{left:8px;top:8px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.shell{display:grid;grid-template-columns:248px minmax(0,1fr);min-height:100vh}
/* sidebar */
.sidebar{background:linear-gradient(180deg,#0a1624,#0d1a29);border-right:1px solid var(--line);
  padding:20px 16px;display:flex;flex-direction:column;gap:20px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:12px}
.brand .mark{width:40px;height:40px;border-radius:10px;display:grid;place-items:center;flex:none;
  background:linear-gradient(145deg,#0ea5e9,#1d4ed8);color:#fff;font-weight:800;font-size:17px;
  box-shadow:0 0 0 1px rgba(56,189,248,.35),0 6px 20px rgba(37,99,235,.28)}
.brand .name{font-size:19px;font-weight:800;letter-spacing:.06em;color:#f2f8ff;line-height:1.1}
.brand .sub{font-size:10px;color:var(--muted);letter-spacing:.14em;text-transform:uppercase}
.nav{display:flex;flex-direction:column;gap:4px}
.nav a{display:flex;align-items:center;gap:10px;min-height:44px;padding:8px 12px;border-radius:var(--radius-sm);
  color:#c7d6e6;font-weight:600;font-size:14px}
.nav a:hover{background:rgba(56,189,248,.08);text-decoration:none;color:#fff}
.nav a[aria-current="page"]{background:rgba(56,189,248,.14);color:var(--accent-ink);
  box-shadow:inset 2px 0 0 var(--accent)}
.nav .ic{font-family:var(--mono);font-size:12px;color:var(--muted);width:18px;text-align:center}
.sidebar .search{margin-top:auto}
.sidebar label{display:block;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin-bottom:6px}
.sidebar input[type="search"]{width:100%;min-height:44px;background:#0d1a29;color:var(--text);
  border:1px solid var(--line);border-radius:var(--radius-sm);padding:8px 12px;font:inherit}
.sidebar input[type="search"]:focus{border-color:var(--accent)}
.side-note{font-size:12px;color:var(--muted);border-top:1px solid var(--line);padding-top:12px}
/* main column */
.main{padding:28px clamp(16px,4vw,44px) 48px;max-width:1240px;width:100%;margin:0 auto}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--accent-ink)}
h1{font-size:clamp(24px,3.4vw,34px);line-height:1.15;margin:6px 0 4px;color:#f2f8ff;letter-spacing:-.01em}
.lede{color:var(--muted);margin:0 0 20px;max-width:72ch}
h2{font-size:18px;margin:28px 0 10px;color:#eaf4ff}
h3{font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:20px 0 8px}
code,.mono{font-family:var(--mono);font-size:.92em;color:#a5d8f5;word-break:break-all}
.card{background:linear-gradient(180deg,rgba(20,35,52,.9),rgba(16,28,43,.9));
  border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;margin:0 0 16px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0}
.kpi{background:linear-gradient(160deg,rgba(20,35,52,.95),rgba(13,26,41,.95));border:1px solid var(--line);
  border-radius:var(--radius);padding:14px 16px;min-height:96px;position:relative;overflow:hidden}
.kpi::before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:var(--accent)}
.kpi.green::before{background:#22c55e}.kpi.amber::before{background:#f59e0b}.kpi.red::before{background:#ef4444}
.kpi .label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.kpi .value{color:#f2f8ff;font-size:28px;font-weight:750;line-height:1.15;margin-top:4px;font-variant-numeric:tabular-nums}
.kpi .hint{color:var(--muted);font-size:12px;margin-top:2px}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);background:var(--panel)}
table{border-collapse:collapse;width:100%;font-size:14px}
th{text-align:left;font-size:11px;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);
  background:var(--panel-2);position:sticky;top:0}
th,td{border-bottom:1px solid var(--line);padding:10px 14px;vertical-align:top}
tbody tr{transition:background .15s ease-out}
tbody tr:hover{background:rgba(56,189,248,.05)}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11.5px;font-weight:650;border:1px solid var(--line)}
.pill--green{background:var(--green-bg);color:var(--green);border-color:rgba(34,197,94,.4)}
.pill--red{background:var(--red-bg);color:var(--red);border-color:rgba(239,68,68,.4)}
.pill--amber{background:var(--amber-bg);color:var(--amber);border-color:rgba(245,158,11,.4)}
.pill--blue{background:rgba(56,189,248,.12);color:var(--accent-ink);border-color:rgba(56,189,248,.38)}
.pill--gray{background:rgba(139,161,183,.10);color:#a9bfd4}
.btn{display:inline-flex;align-items:center;min-height:44px;padding:8px 16px;border-radius:var(--radius-sm);
  border:1px solid #2a4a68;background:#16283a;color:#dcebf8;font-weight:650}
.btn:hover{background:#1a3146;border-color:var(--accent);text-decoration:none;color:#fff}
.btn--primary{background:linear-gradient(145deg,#0b84c4,#1d4ed8);border-color:#2f7fc1;color:#fff}
.alert{border:1px solid rgba(239,68,68,.45);background:var(--red-bg);border-radius:var(--radius-sm);
  padding:12px 16px;margin:0 0 16px;color:#fecaca}
.alert--ok{border-color:rgba(34,197,94,.4);background:var(--green-bg);color:#bbf7d0}
.empty{text-align:center;padding:36px 16px;border:1px dashed var(--line);border-radius:var(--radius);color:var(--muted)}
.empty .big{font-size:28px;display:block;margin-bottom:6px}
.empty code{color:var(--accent-ink)}
dl.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px 24px;margin:0}
dl.meta dt{font-size:11px;letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
dl.meta dd{margin:2px 0 10px;font-weight:600;overflow-wrap:anywhere}
footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);margin-top:36px;padding-top:14px}
@media (max-width:860px){
  .shell{grid-template-columns:1fr}
  .sidebar{position:static;height:auto;flex-direction:column;gap:12px}
  .nav{flex-direction:row;flex-wrap:wrap}
  .sidebar .search{margin-top:0}
  .main{padding-top:16px}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{transition:none!important;animation:none!important;scroll-behavior:auto!important}
}
"""


def validate_host(host: str, allow_network: bool) -> str:
    if host in _LOOPBACK:
        return host
    if not allow_network:
        raise SystemExit(
            f"Refusing to bind non-loopback host {host!r}. "
            "ForensiX data is sensitive: serve on 127.0.0.1 (default) or pass --allow-network explicitly."
        )
    return host


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _pill(text, tone="gray") -> str:
    return f'<span class="pill pill--{tone}">{_esc(text)}</span>'


def _verification_pill(status: str) -> str:
    tone = {"Verified": "green", "Mismatch": "red", "Failed": "red",
            "Pending": "amber", "Unverified": "gray"}.get(status, "gray")
    return _pill(status, tone)


def _priority_pill(value: str) -> str:
    tone = {"Critical": "red", "High": "amber", "Medium": "blue", "Low": "gray"}.get(value, "gray")
    return _pill(value, tone)


def _page(title: str, body: str, current: str = "/", eyebrow: str = "ForensiX · Local viewer") -> str:
    def nav_item(href, icon, label):
        aria = ' aria-current="page"' if current == href or (href != "/" and current.startswith(href)) else ""
        return f'<a href="{href}"{aria}><span class="ic" aria-hidden="true">{icon}</span>{label}</a>'

    return (
        "<!doctype html>\n<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{_esc(title)} — ForensiX</title>"
        f"<meta name='description' content='ForensiX local-forensics viewer: {_esc(title)}'>"
        f"<style>{_CSS}</style></head><body>"
        "<a class='skip-link' href='#main'>Skip to content</a>"
        "<div class='shell'>"
        "<header class='sidebar'>"
        "<div class='brand'><span class='mark' aria-hidden='true'>FX</span>"
        "<span><span class='name'>FORENSIX</span><br><span class='sub'>Digital Forensics</span></span></div>"
        "<nav class='nav' aria-label='Primary'>"
        + nav_item("/", "▦", "Dashboard")
        + nav_item("/cases", "◈", "Cases")
        + nav_item("/console", "▣", "Console")
        + "</nav>"
        "<form class='search' action='/search' method='get' role='search'>"
        "<label for='q'>Search the vault</label>"
        "<input id='q' name='q' type='search' placeholder='Cases, evidence, notes…' autocomplete='off'>"
        "</form>"
        "<p class='side-note'>Read-only viewer.<br>Data stays on this device —<br>no cloud, no telemetry.</p>"
        "</header>"
        f"<main class='main' id='main'><p class='eyebrow'>{_esc(eyebrow)}</p>"
        f"<h1>{_esc(title)}</h1>{body}"
        "<footer>ForensiX local viewer · educational investigative toolkit — output is not proof of authenticity or legal admissibility. "
        "Originals are never modified; analysis runs on vault copies.</footer>"
        "</main></div></body></html>"
    )


def _kpi(label, value, hint="", tone=""):
    return (f"<div class='kpi {tone}'><div class='label'>{_esc(label)}</div>"
            f"<div class='value'>{_esc(value)}</div><div class='hint'>{_esc(hint)}</div></div>")


def _empty(icon, title, hint_html):
    return f"<div class='empty'><span class='big' aria-hidden='true'>{_esc(icon)}</span><strong>{_esc(title)}</strong><br>{hint_html}</div>"


def _dashboard(session) -> str:
    totals = case_manager.stats_totals(session)
    ev = evidence_manager.evidence_stats(session)
    cases = case_manager.list_cases(session, limit=20)
    alert = ""
    if totals["mismatched"]:
        alert = (f"<p class='alert' role='alert'><strong>{totals['mismatched']} evidence item(s) mismatched.</strong> "
                 "Re-verify from the CLI: <code>forensix evidence verify --case &lt;case&gt;</code></p>")
    kpis = "".join([
        _kpi("Active cases", f"{totals['cases']['active']} / {totals['cases']['total']}", "open investigations"),
        _kpi("Evidence items", totals["evidence_total"], f"{totals['evidence_size']} bytes in vault"),
        _kpi("Verified", totals["verified"], "hash matches vault copy", "green"),
        _kpi("Mismatched", totals["mismatched"], "needs attention" if totals["mismatched"] else "integrity clean",
             "red" if totals["mismatched"] else "green"),
        _kpi("Unverified / pending", totals["unverified"], "run evidence verify", "amber" if totals["unverified"] else ""),
    ])
    if cases:
        case_rows = "".join(
            f"<tr><td><a href='/case/{_esc(c.id)}'><code>{_esc(c.case_number)}</code></a></td>"
            f"<td>{_esc(c.title)}</td><td>{_esc(c.status)}</td><td>{_priority_pill(c.priority)}</td></tr>"
            for c in cases)
        cases_html = (f"<h2>Recent cases</h2><div class='table-wrap'><table>"
                      "<thead><tr><th>Case</th><th>Title</th><th>Status</th><th>Priority</th></tr></thead>"
                      f"<tbody>{case_rows}</tbody></table></div>")
    else:
        cases_html = _empty("◈", "No cases yet",
                            "Create your first case: <code>forensix case create \"My investigation\"</code>, "
                            "then <code>forensix serve</code> again — it will appear here.")
    types = "".join(f"<tr><td><code>{_esc(t['extension'])}</code></td><td>{t['count']}</td><td>{t['size']}</td></tr>"
                    for t in ev["by_type"]) or "<tr><td colspan='3' class='mono'>—</td></tr>"
    body = (alert + f"<p class='lede'>Case, evidence and integrity state from the local vault on this device.</p>"
            f"<div class='kpis'>{kpis}</div>{cases_html}"
            f"<h2>Evidence by type</h2><div class='table-wrap'><table><thead><tr><th>Extension</th><th>Items</th><th>Bytes</th></tr></thead>"
            f"<tbody>{types}</tbody></table></div>")
    return _page("Dashboard", body, current="/")


def _cases(session) -> str:
    rows = "".join(
        f"<tr><td><a href='/case/{_esc(c.id)}'><code>{_esc(c.case_number)}</code></a></td>"
        f"<td>{_esc(c.title)}</td><td>{_esc(c.investigator or '—')}</td>"
        f"<td>{_esc(c.status)}</td><td>{_priority_pill(c.priority)}</td></tr>"
        for c in case_manager.list_cases(session, limit=500))
    body = ("<p class='lede'>Every investigation on this device. Open a case to see its evidence vault, "
            "timeline and chain-of-custody status.</p>"
            + (f"<div class='table-wrap'><table><thead><tr><th>Case</th><th>Title</th><th>Investigator</th>"
               f"<th>Status</th><th>Priority</th></tr></thead><tbody>{rows}</tbody></table></div>"
               if rows else _empty("◈", "No cases yet",
                                    "Create one with <code>forensix case create \"&lt;title&gt;\"</code>.")))
    return _page("Cases", body, current="/cases")


def _case_page(session, case_id: str):
    case = case_manager.get_case(session, case_id)
    if case is None:
        return None
    summary = case_manager.case_summary(session, case.id)
    items = evidence_manager.list_evidence(session, case_id=case.id, limit=500)
    chain = chain_of_custody.verify_case_chain(session, case_id=case.id)
    chain_html = ('<p class="alert alert--ok" role="status"><strong>Chain of custody: VALID</strong> — '
                  f"{chain.checked} event(s) verified.</p>" if chain.valid else
                  f"<p class='alert' role='alert'><strong>Chain of custody: BROKEN</strong> — {_esc('; '.join(chain.errors[:2]))}</p>")
    kpis = "".join([
        _kpi("Evidence", summary["evidence_count"], "items in vault"),
        _kpi("Timeline events", summary["timeline_count"], "normalised to UTC"),
        _kpi("Notes", summary["notes_count"], "analyst observations"),
        _kpi("Custody events", summary["custody_count"], "hash-chained", "green" if chain.valid else "red"),
    ])
    if items:
        ev_rows = "".join(
            f"<tr><td><a href='/evidence/{_esc(e.id)}'><code>{_esc(e.evidence_number)}</code></a></td>"
            f"<td>{_esc(e.original_filename)}</td><td>{_esc(e.detected_format or e.extension or '—')}</td>"
            f"<td>{e.size_bytes}</td><td>{_verification_pill(e.verification_status)}</td>"
            f"<td><code>{_esc((e.sha256 or '')[:16])}…</code></td></tr>"
            for e in items)
        ev_html = (f"<div class='table-wrap'><table><thead><tr><th>#</th><th>File</th><th>Format</th>"
                   f"<th>Bytes</th><th>Verification</th><th>SHA-256</th></tr></thead><tbody>{ev_rows}</tbody></table></div>")
    else:
        ev_html = _empty("⛁", "No evidence imported yet",
                         f"Import with <code>forensix evidence import {_esc(case.case_number)} &lt;path&gt;</code>.")
    meta = (f"<dl class='meta'><dt>Status</dt><dd>{_esc(case.status)}</dd>"
            f"<dt>Priority</dt><dd>{_priority_pill(case.priority)}</dd>"
            f"<dt>Investigator</dt><dd>{_esc(case.investigator or '—')}</dd>"
            f"<dt>Reference</dt><dd><code>{_esc(case.reference_number or '—')}</code></dd></dl>")
    body = (f"<p class='lede'>{_esc(case.description)}</p>{chain_html}"
            f"<div class='card'>{meta}</div><div class='kpis'>{kpis}</div>"
            f"<p><a class='btn' href='/timeline/{_esc(case.id)}'>Open timeline →</a></p>"
            f"<h2>Evidence vault</h2>{ev_html}")
    return _page(case.title, body, current="/cases", eyebrow=f"Case {_esc(case.case_number)} · Evidence locker")


def _evidence_page(session, evidence_id: str):
    ev = evidence_manager.get_evidence(session, evidence_id)
    if ev is None:
        return None
    hashes = evidence_manager.evidence_chain(session, evidence_id)
    hash_rows = "".join(f"<tr><td>{_esc(h.algorithm.upper())}</td><td><code>{_esc(h.digest)}</code></td></tr>" for h in hashes)
    grouped = grouped_metadata(session, evidence_id)
    meta_parts = []
    for category, records in grouped.items():
        rows = "".join(f"<tr><td><code>{_esc(r.key)}</code></td><td>{_esc(r.value)}</td></tr>" for r in records)
        meta_parts.append(f"<h3>{_esc(category)}</h3><div class='table-wrap'><table><tbody>{rows}</tbody></table></div>")
    meta = (f"<dl class='meta'>"
            f"<dt>Evidence #</dt><dd><code>{_esc(ev.evidence_number)}</code></dd>"
            f"<dt>Verification</dt><dd>{_verification_pill(ev.verification_status)}</dd>"
            f"<dt>Import status</dt><dd>{_esc(ev.import_status)}</dd>"
            f"<dt>Size</dt><dd>{ev.size_bytes} bytes</dd>"
            f"<dt>Detected format</dt><dd>{_esc(ev.detected_format or '—')}</dd>"
            f"<dt>Stored on this device</dt><dd><code>{_esc(ev.stored_path)}</code></dd></dl>")
    body = (f"<div class='card'>{meta}</div><h2>Hashes</h2>"
            f"<div class='table-wrap'><table><thead><tr><th>Algorithm</th><th>Digest</th></tr></thead>"
            f"<tbody>{hash_rows}</tbody></table></div>"
            + ("".join(meta_parts) if meta_parts else
               _empty("▤", "No metadata extracted yet",
                      "Run <code>forensix evidence analyze " + _esc(ev.evidence_number) + "</code> to extract metadata and timeline events.")))
    return _page(ev.original_filename, body, current="/cases", eyebrow=f"Evidence {_esc(ev.evidence_number)}")


def _search_page(session, query: str) -> str:
    results = search_engine.search_all(session, query)
    if results.hits:
        rows = "".join(
            f"<tr><td>{_pill(h.category, 'blue')}</td><td><code>{_esc(h.identifier)}</code></td>"
            f"<td>{_esc(h.title)}</td><td>{_esc(h.subtitle)}</td></tr>"
            for h in results.hits)
        body = (f"<div class='table-wrap'><table><thead><tr><th>Source</th><th>Id</th><th>Title</th>"
                f"<th>Detail</th></tr></thead><tbody>{rows}</tbody></table></div>")
    else:
        body = _empty("⌕", "No hits", f"Nothing matched <code>{_esc(query)}</code>. Try a filename, case number, or investigator name.")
    return _page(f"Search: {query}", body, current="/search")


def _timeline_page(session, case_id: str):
    case = case_manager.get_case(session, case_id)
    if case is None:
        return None
    events = timeline_engine.list_events(session, case_id=case.id, limit=500)
    rows_data = timeline_engine.events_to_rows(events)
    rows = "".join(
        f"<tr><td><code>{_esc(r.get('timestamp_utc') or '')}</code></td>"
        f"<td>{_pill(r.get('category',''), 'gray')}</td><td>{_esc(r.get('description') or '')}</td></tr>"
        for r in rows_data)
    body = (f"<p class='lede'>All timestamps normalised to UTC; original values and quality flags are preserved in exports "
            f"(<code>forensix timeline {_esc(case.case_number)}</code>).</p>"
            + (f"<div class='table-wrap'><table><thead><tr><th>UTC</th><th>Category</th><th>Event</th></tr></thead>"
               f"<tbody>{rows}</tbody></table></div>"
               if rows else _empty("◷", "No timeline events yet",
                                    "Analyze evidence to generate events: <code>forensix evidence analyze --case " + _esc(case.case_number) + "</code>.")))
    return _page(f"Timeline — {case.case_number}", body, current="/cases", eyebrow=f"Case {_esc(case.case_number)} · Timeline")


def _case_dict(c):
    return {"id": c.id, "case_number": c.case_number, "title": c.title, "description": c.description,
            "investigator": c.investigator, "organization": c.organization,
            "reference_number": c.reference_number, "status": c.status, "priority": c.priority,
            "tags": c.tags, "is_demo": c.is_demo}


def _evidence_dict(e):
    return {"id": e.id, "evidence_number": e.evidence_number, "filename": e.original_filename,
            "extension": e.extension, "detected_format": e.detected_format, "size_bytes": e.size_bytes,
            "sha256": e.sha256, "verification_status": e.verification_status,
            "import_status": e.import_status, "stored_path": e.stored_path, "source_path": e.source_path,
            "imported_by": e.imported_by, "description": e.description, "tags": e.tags}


def _api_get(path: str, query: dict):
    """JSON API backing the /console SPA. Returns (payload, status)."""
    from core import notes_manager
    from core.integrity_checker import verification_summary

    parts = [p for p in path.split("/") if p]  # ['api', ...]
    with db.session_scope() as session:
        if path == "/api/stats":
            return {"totals": case_manager.stats_totals(session),
                    "evidence": evidence_manager.evidence_stats(session),
                    "verification": verification_summary(session)}, 200
        if path == "/api/cases":
            limit = int(query.get("limit", ["200"])[0] or 200)
            return [_case_dict(c) for c in case_manager.list_cases(session, limit=min(limit, 1000))], 200
        if len(parts) == 3 and parts[1] == "cases":
            case = case_manager.get_case(session, parts[2])
            if case is None:
                return {"error": "case not found"}, 404
            chain = chain_of_custody.verify_case_chain(session, case_id=case.id)
            return {"case": _case_dict(case), "summary": case_manager.case_summary(session, case.id),
                    "evidence": [_evidence_dict(e) for e in
                                 evidence_manager.list_evidence(session, case_id=case.id, limit=1000)],
                    "custody_valid": chain.valid, "custody_errors": chain.errors[:5]}, 200
        if len(parts) == 3 and parts[1] == "evidence":
            ev = evidence_manager.get_evidence(session, parts[2])
            if ev is None:
                return {"error": "evidence not found"}, 404
            grouped = grouped_metadata(session, ev.id)
            result = _evidence_dict(ev)
            result["hashes"] = [{"algorithm": h.algorithm, "digest": h.digest}
                                for h in evidence_manager.evidence_chain(session, ev.id)]
            result["metadata"] = {cat: [{"key": r.key, "value": r.value} for r in records]
                                  for cat, records in grouped.items()}
            return result, 200
        if len(parts) == 3 and parts[1] == "timeline":
            return timeline_engine.events_to_rows(
                timeline_engine.list_events(session, case_id=parts[2], limit=5000)), 200
        if path == "/api/search":
            res = search_engine.search_all(session, query.get("q", [""])[0])
            return [{"category": h.category, "identifier": h.identifier, "title": h.title,
                     "subtitle": h.subtitle, "case_id": h.case_id} for h in res.hits], 200
        if path == "/api/duplicates":
            case_id = query.get("case_id", [None])[0] or None
            groups = duplicate_detector.find_duplicates(session, case_id=case_id)
            return [duplicate_detector.group_summary(g) for g in groups], 200
        if path == "/api/notes":
            case_id = query.get("case_id", [""])[0] or ""
            notes = notes_manager.list_notes(session, case_id=case_id)
            return [{"id": n.id, "category": n.category, "title": n.title,
                     "description": n.description, "author": n.author} for n in notes], 200
    return {"error": "unknown api route"}, 404


def _api_post(path: str, body: dict):
    """Write actions for the console (verify/analyze/hash/report). Localhost tool:
    the operator acting through their own browser on their own device files."""
    from core.hash_engine import folder_manifest, hash_file
    from core.integrity_checker import verify_case, verify_evidence
    from core.metadata_engine import analyze_case, analyze_evidence

    with db.session_scope() as session:
        if path == "/api/hash":
            target = Path(str(body.get("path", ""))).expanduser()
            algos = ["sha256", "sha512"] if body.get("sha512") else ["sha256"]
            if target.is_dir():
                outcomes = folder_manifest(target, algos)
            elif target.is_file():
                outcomes = [hash_file(target, algos)]
            else:
                return {"error": f"no such file or folder: {target}"}, 400
            return [{"path": o.path, "status": o.status, "sha256": o.digest("sha256"),
                     "sha512": o.digest("sha512"), "error": o.error} for o in outcomes], 200
        if path == "/api/evidence/verify":
            if body.get("case_id"):
                results = verify_case(session, str(body["case_id"]), operator="console")
            elif body.get("evidence_id"):
                results = [verify_evidence(session, str(body["evidence_id"]), operator="console")]
            else:
                return {"error": "case_id or evidence_id required"}, 400
            return [{"evidence_number": r.evidence_number, "status": r.status,
                     "expected": r.expected, "actual": r.actual, "error": r.error} for r in results], 200
        if path == "/api/evidence/analyze":
            if body.get("case_id"):
                return analyze_case(session, str(body["case_id"]), operator="console"), 200
            if body.get("evidence_id"):
                return [analyze_evidence(session, str(body["evidence_id"]), operator="console")], 200
            return {"error": "case_id or evidence_id required"}, 400
        if path == "/api/report":
            from reports.export_service import generate_report
            fmt = str(body.get("format", "html")).lower()
            if fmt not in {"pdf", "html", "json", "csv"}:
                return {"error": "format must be pdf|html|json|csv"}, 400
            result = generate_report(session, str(body.get("case_id", "")),
                                     file_format=fmt, generated_by="console", analyst_name="console")
            return {"path": str(result["path"]), "sha256": result["sha256"],
                    "format": result["format"], "size_bytes": result["size_bytes"]}, 200
    return {"error": "unknown api route"}, 404


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep stdout clean
        pass

    def _send(self, body: str, status: int = 200):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, payload, status: int = 200):
        raw = json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1_000_000:
                self._send_json({"error": "request too large"}, 413)
                return
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if not isinstance(body, dict):
                self._send_json({"error": "JSON object required"}, 400)
                return
            payload, status = _api_post(parsed.path, body)
            self._send_json(payload, status)
        except Exception as exc:
            self._send_json({"error": str(exc)[:300]}, 400)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query).get("q", [""])[0]
        if path.startswith("/api/"):
            try:
                payload, status = _api_get(path, parse_qs(parsed.query))
            except Exception as exc:
                payload, status = {"error": str(exc)[:300]}, 400
            self._send_json(payload, status)
            return
        if path == "/console":
            console = Path(__file__).resolve().parent / "web" / "console.html"
            if console.is_file():
                raw = console.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send(_page("Not found", "<p>Console asset missing.</p>"), 404)
            return
        try:
            with db.session_scope() as session:
                body = None
                if path == "/":
                    body = _dashboard(session)
                elif path == "/cases":
                    body = _cases(session)
                elif path.startswith("/case/"):
                    body = _case_page(session, path[len("/case/"):])
                elif path.startswith("/evidence/"):
                    body = _evidence_page(session, path[len("/evidence/"):])
                elif path.startswith("/timeline/"):
                    body = _timeline_page(session, path[len("/timeline/"):])
                elif path == "/search":
                    body = _search_page(session, query)
        except Exception as exc:  # never leak tracebacks to the browser
            self._send(_page("Error", f"<div class='empty'><strong>Could not render this page.</strong><br>{_esc(exc)}</div>"), 500)
            return
        if body is None:
            self._send(_page("Not found", _empty("⌕", "Not found", "This case, evidence item or route does not exist in the local vault.")), 404)
        else:
            self._send(body)


def build_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    db.init_db()
    return ThreadingHTTPServer((host, port), _Handler)


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = build_server(host, port)
    bound_host, bound_port = server.server_address[:2]
    print(f"ForensiX local viewer: http://{bound_host}:{bound_port}/  (Ctrl+C to stop, read-only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
