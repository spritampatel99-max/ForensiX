"""ForensiX command-line interface (headless twin of the Streamlit UI).

Everything runs against the local device files: the SQLite database and the
evidence vault under FORENSIX_STORAGE (default: ./storage next to the repo).
No Streamlit/pandas/plotly imports — core, database and reports only.

Examples:
    python -m cli init
    python -m cli case create "Warehouse theft" --investigator Priya
    python -m cli evidence import FX-2026-0001 ~/evidence/photos --operator priya
    python -m cli evidence analyze --case FX-2026-0001
    python -m cli evidence verify --case FX-2026-0001
    python -m cli report FX-2026-0001 --format html
    python -m cli serve                      # http://127.0.0.1:8765 (read-only)
    python -m cli hash file.bin --manifest MANIFEST.txt

Add --json to any command for machine-readable output (scripting/CI).
Exit codes: 0 ok, 1 operation completed with issues, 2 usage/resolution error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import config
from core import case_manager, chain_of_custody, duplicate_detector, evidence_manager, integrity_checker
from core import search_engine, timeline_engine
from core.hash_engine import folder_manifest, hash_file, manifest_text
from core.metadata_engine import analyze_case, analyze_evidence
from database import db


def _emit(payload: Any, as_json: bool, human: str) -> None:
    print(json.dumps(payload, indent=2, default=str, ensure_ascii=False) if as_json else human)


def _resolve_case(session, ref: str):
    case = case_manager.get_case_by_number(session, ref) or case_manager.get_case(session, ref)
    if case is None:
        raise SystemExit(f"error: case not found: {ref} (try 'python -m cli case list')")
    session.expunge(case)
    return case


def _resolve_evidence(session, ref: str):
    ev = evidence_manager.get_evidence(session, ref)
    if ev is None:  # allow lookup by evidence number within any case (first match)
        from sqlalchemy import select
        from database.models import Evidence as _Ev
        ev = session.scalar(select(_Ev).where(_Ev.evidence_number == ref))
    if ev is None:
        raise SystemExit(f"error: evidence not found: {ref}")
    session.expunge(ev)
    return ev


# --------------------------------------------------------------------- commands
def cmd_init(args) -> int:
    db.init_db()
    payload = {"database": str(config.DB_PATH), "storage": str(config.STORAGE_DIR),
               "evidence_vault": str(config.EVIDENCE_DIR), "reports": str(config.REPORTS_DIR)}
    _emit(payload, args.as_json,
          f"ForensiX initialized.\n  database : {config.DB_PATH}\n  storage  : {config.STORAGE_DIR}\n"
          f"  vault    : {config.EVIDENCE_DIR}\nNext: python -m cli case create \"<title>\"")
    return 0


def cmd_case_create(args) -> int:
    with db.session_scope() as s:
        case = case_manager.create_case(
            s, title=args.title, description=args.description, investigator=args.investigator,
            organization=args.organization, reference_number=args.reference,
            priority=args.priority, status=args.status, tags=args.tags,
            case_number=args.case_number, operator=args.operator)
        number, cid = case.case_number, case.id
    _emit({"case_number": number, "id": cid, "title": args.title}, args.as_json,
          f"Created case {number} ({cid})\nImport evidence: python -m cli evidence import {number} <path>")
    return 0


def cmd_case_list(args) -> int:
    with db.session_scope() as s:
        cases = case_manager.list_cases(s, status=args.status, include_demo=args.include_demo, limit=args.limit)
        rows = [{"case_number": c.case_number, "id": c.id, "title": c.title, "status": c.status,
                 "priority": c.priority, "investigator": c.investigator, "demo": c.is_demo} for c in cases]
    lines = "\n".join(f"{r['case_number']:18} {r['status']:14} {r['priority']:9} {r['title']}" for r in rows) or "(no cases)"
    _emit(rows, args.as_json, lines)
    return 0


def cmd_evidence_import(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case)
        result = evidence_manager.import_files(
            s, case_id=case.id, paths=args.paths, operator=args.operator,
            description=args.description, tags=args.tags, compute_sha512=args.sha512,
            recursive=not args.no_recursive)
        payload = {
            "case_number": case.case_number,
            "imported": [{"evidence_number": e.evidence_number, "id": e.id,
                          "filename": e.original_filename, "sha256": e.sha256, "status": e.verification_status}
                         for e in result.evidence],
            "issues": [{"path": i.path, "error": i.error, "severity": i.severity} for i in result.issues],
            "cancelled": result.cancelled,
        }
    human = "\n".join(f"imported {r['evidence_number']} {r['filename']} sha256={r['sha256'][:16]}… ({r['status']})" for r in payload["imported"])
    if payload["issues"]:
        human += "\n" + "\n".join(f"ISSUE [{i['severity']}] {i['path']}: {i['error']}" for i in payload["issues"])
    _emit(payload, args.as_json, human or "Nothing imported (see issues).")
    return 1 if payload["issues"] else 0


def cmd_evidence_list(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case) if args.case else None
        items = evidence_manager.list_evidence(s, case_id=case.id if case else None,
                                               search=args.search, limit=args.limit)
        rows = [{"evidence_number": e.evidence_number, "id": e.id, "filename": e.original_filename,
                 "format": e.detected_format, "bytes": e.size_bytes,
                 "verification": e.verification_status, "sha256": e.sha256} for e in items]
    lines = "\n".join(f"{r['evidence_number']:14} {r['verification']:10} {r['filename']}" for r in rows) or "(no evidence)"
    _emit(rows, args.as_json, lines)
    return 0


def cmd_evidence_analyze(args) -> int:
    with db.session_scope() as s:
        if args.case:
            case = _resolve_case(s, args.case)
            summaries = analyze_case(s, case.id, operator=args.operator)
        else:
            ev = _resolve_evidence(s, args.evidence)
            summaries = [analyze_evidence(s, ev.id, operator=args.operator)]
    _emit(summaries, args.as_json,
          "\n".join(f"{str(x.get('evidence_id', '?'))[:8]}…: {x.get('fields', 0)} metadata fields, "
                    f"{x.get('timeline_events', 0)} timeline events, {len(x.get('warnings', []))} warnings"
                    for x in summaries) or "Analyzed.")
    return 0


def cmd_evidence_verify(args) -> int:
    with db.session_scope() as s:
        if args.case:
            case = _resolve_case(s, args.case)
            results = integrity_checker.verify_case(s, case.id, operator=args.operator)
        else:
            ev = _resolve_evidence(s, args.evidence)
            results = [integrity_checker.verify_evidence(s, ev.id, operator=args.operator)]
        rows = [{"evidence_number": r.evidence_number, "filename": r.filename, "status": r.status,
                 "expected": r.expected, "actual": r.actual, "error": r.error} for r in results]
    bad = [r for r in rows if r["status"] != "Verified"]
    lines = "\n".join(f"{r['evidence_number']:14} {r['status']:10} {r['filename']}" for r in rows) or "(nothing to verify)"
    _emit(rows, args.as_json, lines + (f"\n{len(bad)} NOT verified." if bad else "\nAll verified."))
    return 1 if bad else 0


def cmd_hash(args) -> int:
    algos = ["sha256", "sha512"] if args.sha512 else ["sha256"]
    target = Path(args.path)
    lines: list[str] = []
    rows = []
    paths = sorted(p for p in target.rglob("*") if p.is_file()) if target.is_dir() else [target]
    outcomes = []
    for p in paths:
        o = hash_file(p, algos)
        outcomes.append(o)
        rows.append({"path": str(p), "status": o.status, "sha256": o.digest("sha256"), "error": o.error})
        lines.append(f"{o.digest('sha256') or 'ERROR'}  {p}  [{o.status}]")
    if args.manifest:
        entries = folder_manifest(target, algos) if target.is_dir() else outcomes
        Path(args.manifest).write_text(manifest_text(entries), encoding="utf-8")
        lines.append(f"manifest written: {args.manifest}")
    _emit(rows, args.as_json, "\n".join(lines))
    return 0 if all(r["status"] == "ok" for r in rows) else 1


def cmd_timeline(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case)
        events = timeline_engine.list_events(s, case_id=case.id, limit=50000)
        if args.format == "csv":
            text = timeline_engine.export_csv(events, case.case_number)
        else:
            text = timeline_engine.export_json(events)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        _emit({"events": len(events), "out": args.out}, args.as_json, f"{len(events)} events -> {args.out}")
    else:
        print(text)
    return 0


def cmd_duplicates(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case) if args.case else None
        groups = duplicate_detector.find_duplicates(s, case_id=case.id if case else None)
        if args.format == "json":
            text = duplicate_detector.export_duplicates_json(groups)
        else:
            text = duplicate_detector.export_duplicates_csv(groups)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        _emit({"groups": len(groups), "out": args.out}, args.as_json, f"{len(groups)} duplicate group(s) -> {args.out}")
    else:
        print(text)
    return 0


def cmd_custody(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case)
        chain = chain_of_custody.verify_case_chain(s, case_id=case.id)
        payload = {"case_number": case.case_number, "valid": chain.valid, "total": chain.total,
                   "checked": chain.checked, "errors": chain.errors}
        if args.export:
            events = chain_of_custody.list_custody_events(s, case_id=case.id)
            if args.export_format == "json":
                text = chain_of_custody.export_custody_json(s, events)
            else:
                text = chain_of_custody.export_custody_csv(events)
            fname = args.export if args.export not in (".json", ".csv") else f"custody_{case.case_number}.{args.export_format}"
            Path(fname).write_text(text, encoding="utf-8")
            payload["export"] = fname
    human = f"chain of custody for {payload['case_number']}: {'VALID' if payload['valid'] else 'BROKEN'} ({payload['checked']}/{payload['total']} checked)"
    if payload["errors"]:
        human += "\n" + "\n".join(f"  {e}" for e in payload["errors"][:10])
    if payload.get("export"):
        human += f"\nexported -> {payload['export']}"
    _emit(payload, args.as_json, human)
    return 0 if payload["valid"] else 1


def cmd_search(args) -> int:
    with db.session_scope() as s:
        case = _resolve_case(s, args.case) if args.case else None
        res = search_engine.search_all(s, args.query, case_id=case.id if case else None)
        rows = [{"category": h.category, "identifier": h.identifier, "title": h.title, "subtitle": h.subtitle} for h in res.hits]
    lines = "\n".join(f"[{r['category']}] {r['identifier']} — {r['title']}" for r in rows) or "(no hits)"
    _emit(rows, args.as_json, lines)
    return 0


def cmd_report(args) -> int:
    from reports.export_service import generate_report
    with db.session_scope() as s:
        case = _resolve_case(s, args.case)
        result = generate_report(s, case.id, file_format=args.format, output_dir=args.out_dir,
                                 generated_by=args.operator, analyst_name=args.operator)
        payload = {"path": str(result["path"]), "sha256": result["sha256"],
                   "format": result["format"], "bytes": result["size_bytes"]}
    _emit(payload, args.as_json, f"report written: {payload['path']}\nsha256: {payload['sha256']}")
    return 0


def cmd_stats(args) -> int:
    with db.session_scope() as s:
        payload = {"totals": case_manager.stats_totals(s, include_demo=args.include_demo),
                   "evidence": evidence_manager.evidence_stats(s, include_demo=args.include_demo),
                   "database": str(config.DB_PATH)}
    t = payload["totals"]
    human = (f"cases: {t['cases']['total']} (active {t['cases']['active']}) · evidence: {t['evidence_total']} "
             f"· verified: {t['verified']} · mismatched: {t['mismatched']}\ndatabase: {config.DB_PATH}")
    _emit(payload, args.as_json, human)
    return 0


def cmd_serve(args) -> int:
    from cli.server import serve, validate_host
    validate_host(args.host, args.allow_network)
    serve(args.host, args.port)
    return 0


# --------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="forensix", description="ForensiX CLI — local-first forensics toolkit (data stays in local device files).")
    p.add_argument("--json", dest="as_json", action="store_true", help="machine-readable JSON output")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the local database/storage files").set_defaults(func=cmd_init)

    pc = sub.add_parser("case", help="manage cases")
    pcc = pc.add_subparsers(dest="case_command", required=True)
    c = pcc.add_parser("create", help="create a case"); c.set_defaults(func=cmd_case_create)
    c.add_argument("title"); c.add_argument("--description", default=""); c.add_argument("--investigator", default="")
    c.add_argument("--organization", default=""); c.add_argument("--reference", default="")
    c.add_argument("--priority", default="Medium", choices=config.CASE_PRIORITIES)
    c.add_argument("--status", default="Open", choices=config.CASE_STATUSES)
    c.add_argument("--tags", default=""); c.add_argument("--case-number", default=None)
    c.add_argument("--operator", default="operator")
    l = pcc.add_parser("list", help="list cases"); l.set_defaults(func=cmd_case_list)
    l.add_argument("--status", default=None); l.add_argument("--limit", type=int, default=100)
    l.add_argument("--include-demo", action="store_true", help="include demo cases")

    pe = sub.add_parser("evidence", help="import/list/analyze/verify evidence")
    pec = pe.add_subparsers(dest="evidence_command", required=True)
    i = pec.add_parser("import", help="import files/folders into a case vault"); i.set_defaults(func=cmd_evidence_import)
    i.add_argument("case"); i.add_argument("paths", nargs="+")
    i.add_argument("--operator", default="operator"); i.add_argument("--description", default="")
    i.add_argument("--tags", default=""); i.add_argument("--sha512", action="store_true")
    i.add_argument("--no-recursive", action="store_true")
    el = pec.add_parser("list", help="list evidence"); el.set_defaults(func=cmd_evidence_list)
    el.add_argument("case", nargs="?", default=None); el.add_argument("--search", default=""); el.add_argument("--limit", type=int, default=200)
    for name, fn in (("analyze", cmd_evidence_analyze), ("verify", cmd_evidence_verify)):
        x = pec.add_parser(name, help=f"{name} evidence (one item or a whole case)")
        x.set_defaults(func=fn)
        x.add_argument("evidence", nargs="?", default=None, help="evidence id or number")
        x.add_argument("--case", default=None, help="case number/id: apply to all its evidence")
        x.add_argument("--operator", default="operator")

    h = sub.add_parser("hash", help="hash a file/folder without a database"); h.set_defaults(func=cmd_hash)
    h.add_argument("path"); h.add_argument("--sha512", action="store_true"); h.add_argument("--manifest", default=None)

    t = sub.add_parser("timeline", help="export a case timeline"); t.set_defaults(func=cmd_timeline)
    t.add_argument("case"); t.add_argument("--format", choices=["csv", "json"], default="csv"); t.add_argument("--out", default=None)

    d = sub.add_parser("duplicates", help="find duplicate evidence"); d.set_defaults(func=cmd_duplicates)
    d.add_argument("case", nargs="?", default=None); d.add_argument("--format", choices=["csv", "json"], default="csv"); d.add_argument("--out", default=None)

    cu = sub.add_parser("custody", help="verify/export chain of custody"); cu.set_defaults(func=cmd_custody)
    cu.add_argument("case"); cu.add_argument("--export", nargs="?", const=".csv", default=None)
    cu.add_argument("--export-format", choices=["csv", "json"], default="csv")

    se = sub.add_parser("search", help="search cases/evidence/metadata/notes/timeline"); se.set_defaults(func=cmd_search)
    se.add_argument("query"); se.add_argument("--case", default=None)

    r = sub.add_parser("report", help="generate a case report file"); r.set_defaults(func=cmd_report)
    r.add_argument("case"); r.add_argument("--format", choices=["pdf", "html", "json", "csv"], default="html")
    r.add_argument("--out-dir", default=None); r.add_argument("--operator", default="operator")

    st = sub.add_parser("stats", help="dashboard totals from the local database"); st.set_defaults(func=cmd_stats)
    st.add_argument("--include-demo", action="store_true")

    sv = sub.add_parser("serve", help="localhost read-only web viewer (no Streamlit)"); sv.set_defaults(func=cmd_serve)
    sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--allow-network", action="store_true", help="required to bind a non-loopback host")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # evidence analyze/verify need exactly one selector
    if getattr(args, "command", None) == "evidence" and getattr(args, "evidence_command", None) in ("analyze", "verify"):
        if bool(args.evidence) == bool(args.case):
            parser.error("evidence analyze/verify: give an evidence id OR --case, not both/neither")
    db.init_db()
    try:
        return args.func(args)
    except (case_manager.CaseError, evidence_manager.EvidenceError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
