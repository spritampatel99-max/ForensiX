"""Localhost-only, read-only web viewer for ForensiX data (stdlib only).

`forensix serve` renders cases, evidence, metadata, custody and timeline
pages straight from the local SQLite database file — no Streamlit, no
network calls, no mutation endpoints (GET only). Binding is loopback-only
unless the operator passes an explicit non-loopback host AND --allow-network.
"""
from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from core import case_manager, chain_of_custody, evidence_manager, search_engine, timeline_engine
from database import db

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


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


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{_esc(title)} — ForensiX (local viewer)</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;"
        "margin:2rem auto;max-width:1100px;padding:0 1rem}table{border-collapse:collapse;width:100%}"
        "th,td{border:1px solid #30363d;padding:.4rem .6rem;text-align:left;vertical-align:top}"
        "a{color:#58a6ff}code{background:#161b22;padding:.1rem .3rem;border-radius:4px}"
        ".muted{color:#8b949e}input{background:#161b22;color:#e6edf3;border:1px solid #30363d;"
        "padding:.4rem;border-radius:6px}</style></head><body>"
        "<p><a href='/'>Dashboard</a> · <a href='/cases'>Cases</a> "
        "<form action='/search' method='get' style='display:inline'>"
        "<input name='q' placeholder='Search cases, evidence, notes…' size='32'> "
        "<button type='submit'>Search</button></form></p>"
        f"<h1>{_esc(title)}</h1>{body}"
        "<p class='muted'>ForensiX local viewer — read-only, data stays on this device. "
        "Educational toolkit output is not proof of authenticity.</p>"
        "</body></html>"
    )


def _dashboard(session) -> str:
    totals = case_manager.stats_totals(session)
    ev = evidence_manager.evidence_stats(session)
    rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in [
            ("Cases (active / total)", f"{totals['cases']['active']} / {totals['cases']['total']}"),
            ("Evidence items", totals["evidence_total"]),
            ("Verified", totals["verified"]), ("Mismatched", totals["mismatched"]),
            ("Unverified / pending", totals["unverified"]),
            ("Evidence bytes", totals["evidence_size"]),
        ]
    )
    cases = case_manager.list_cases(session, limit=20)
    case_rows = "".join(
        f"<tr><td><a href='/case/{_esc(c.id)}'><code>{_esc(c.case_number)}</code></a></td>"
        f"<td>{_esc(c.title)}</td><td>{_esc(c.status)}</td><td>{_esc(c.priority)}</td></tr>"
        for c in cases
    ) or "<tr><td colspan='4'>No cases yet — create one with: python -m cli case create \"My Case\"</td></tr>"
    types = "".join(f"<tr><td>{_esc(t['extension'])}</td><td>{t['count']}</td><td>{t['size']}</td></tr>" for t in ev["by_type"])
    return _page("Dashboard", f"<table>{rows}</table><h2>Recent cases</h2>"
                 f"<table><tr><th>Case</th><th>Title</th><th>Status</th><th>Priority</th></tr>{case_rows}</table>"
                 f"<h2>Evidence by type</h2><table><tr><th>Extension</th><th>Count</th><th>Bytes</th></tr>{types}</table>")


def _cases(session) -> str:
    rows = "".join(
        f"<tr><td><a href='/case/{_esc(c.id)}'><code>{_esc(c.case_number)}</code></a></td>"
        f"<td>{_esc(c.title)}</td><td>{_esc(c.investigator)}</td><td>{_esc(c.status)}</td><td>{_esc(c.priority)}</td></tr>"
        for c in case_manager.list_cases(session, limit=500)
    )
    return _page("Cases", f"<table><tr><th>Number</th><th>Title</th><th>Investigator</th><th>Status</th><th>Priority</th></tr>{rows}</table>")


def _case_page(session, case_id: str):
    case = case_manager.get_case(session, case_id)
    if case is None:
        return None
    import json as _json
    summary = case_manager.case_summary(session, case.id)
    items = evidence_manager.list_evidence(session, case_id=case.id, limit=500)
    ev_rows = "".join(
        f"<tr><td><a href='/evidence/{_esc(e.id)}'><code>{_esc(e.evidence_number)}</code></a></td>"
        f"<td>{_esc(e.original_filename)}</td><td>{_esc(e.detected_format or e.extension)}</td>"
        f"<td>{e.size_bytes}</td><td>{_esc(e.verification_status)}</td>"
        f"<td><code>{_esc((e.sha256 or '')[:16])}…</code></td></tr>"
        for e in items
    ) or "<tr><td colspan='6'>No evidence imported yet.</td></tr>"
    chain = chain_of_custody.verify_case_chain(session, case_id=case.id)
    chain_txt = "OK" if chain.valid else f"FAILED ({'; '.join(chain.errors[:2])})"
    body = (
        f"<p class='muted'>{_esc(case.case_number)} · {_esc(case.status)} · {_esc(case.priority)} · "
        f"investigator {_esc(case.investigator)}</p><p>{_esc(case.description)}</p>"
        f"<p>Evidence: {summary['evidence_count']} · Timeline events: {summary['timeline_count']} · "
        f"Notes: {summary['notes_count']} · Custody events: {summary['custody_count']} · "
        f"Chain of custody: <b>{_esc(chain_txt)}</b></p>"
        f"<p><a href='/timeline/{_esc(case.id)}'>Timeline →</a></p>"
        f"<table><tr><th>#</th><th>File</th><th>Format</th><th>Bytes</th><th>Verification</th><th>SHA-256</th></tr>{ev_rows}</table>"
    )
    return _page(case.title, body)


def _evidence_page(session, evidence_id: str):
    ev = evidence_manager.get_evidence(session, evidence_id)
    if ev is None:
        return None
    hashes = evidence_manager.evidence_chain(session, evidence_id)
    hash_rows = "".join(f"<tr><td>{_esc(h.algorithm)}</td><td><code>{_esc(h.digest)}</code></td></tr>" for h in hashes)
    from core.metadata_engine import grouped_metadata

    grouped = grouped_metadata(session, evidence_id)
    meta_parts = []
    for category, records in grouped.items():
        rows = "".join(f"<tr><td>{_esc(r.key)}</td><td>{_esc(r.value)}</td></tr>" for r in records)
        meta_parts.append(f"<h3>{_esc(category)}</h3><table>{rows}</table>")
    body = (
        f"<p class='muted'><code>{_esc(ev.evidence_number)}</code> · {_esc(ev.original_filename)} · "
        f"{ev.size_bytes} bytes · import {_esc(ev.import_status)} · verification {_esc(ev.verification_status)}</p>"
        f"<p>Stored on this device at: <code>{_esc(ev.stored_path)}</code></p>"
        f"<h2>Hashes</h2><table>{hash_rows}</table>"
        + ("".join(meta_parts) if meta_parts else "<p>No metadata extracted yet — run: python -m cli evidence analyze &lt;id&gt;</p>")
    )
    return _page(ev.original_filename, body)


def _search_page(session, query: str) -> str:
    results = search_engine.search_all(session, query)
    rows = "".join(
        f"<tr><td>{_esc(h.category)}</td><td>{_esc(h.identifier)}</td><td>{_esc(h.title)}</td><td>{_esc(h.subtitle)}</td></tr>"
        for h in results.hits
    ) or "<tr><td colspan='4'>No hits.</td></tr>"
    return _page(f"Search: {query}", f"<table><tr><th>Category</th><th>Id</th><th>Title</th><th>Detail</th></tr>{rows}</table>")


def _timeline_page(session, case_id: str):
    case = case_manager.get_case(session, case_id)
    if case is None:
        return None
    events = timeline_engine.list_events(session, case_id=case.id, limit=500)
    rows = "".join(
        f"<tr><td>{_esc(r.get('normalized_utc') or r.get('timestamp_utc') or '')}</td>"
        f"<td>{_esc(r.get('category',''))}</td><td>{_esc(r.get('title') or r.get('description') or '')}</td></tr>"
        for r in timeline_engine.events_to_rows(events)
    ) or "<tr><td colspan='3'>No timeline events yet — analyze evidence to generate them.</td></tr>"
    return _page(f"Timeline — {case.case_number}", f"<table><tr><th>UTC</th><th>Category</th><th>Event</th></tr>{rows}</table>")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # keep stdout clean
        pass

    def _send(self, body: str, status: int = 200):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query).get("q", [""])[0]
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
            self._send(_page("Error", f"<p>Could not render: {_esc(exc)}</p>"), 500)
            return
        if body is None:
            self._send(_page("Not found", "<p>Unknown case/evidence or route.</p>"), 404)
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
