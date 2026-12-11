# ForensiX Architecture

## Overview
Local-first Streamlit application. SQLite (SQLAlchemy) is the system of record; the filesystem vault under `storage/` holds immutable evidence copies, extracted derivatives, reports and logs. No network services are required.

## Layers
- **UI (`ui/`, `app.py`)** — Streamlit pages, one module per navigation item, shared theme/components. UI never touches SQL directly except through core services.
- **Core services (`core/`)** — case_manager, evidence_manager (import/vault), hash_engine (streaming), integrity_checker, audit_logger + chain_of_custody (hash-chained), file_identifier (signatures), metadata_engine (orchestrates analyzers), timeline_engine, duplicate_detector, search_engine, notes_manager, timeutil (UTC discipline), applog.
- **Analyzers (`analyzers/`)** — read-only, return `AnalysisOutput` (fields, timestamps, warnings, errors, tables, entries). Malformed input becomes recorded errors, never exceptions to the UI.
- **Database (`database/`)** — `models.py` (12 tables), `db.py` (engine, WAL, FK pragma, backups via SQLite online-backup API).
- **Reports (`reports/`)** — `report_builder` assembles a fact/interpretation-separated dataset; PDF (ReportLab), HTML (Jinja2, autoescaped), JSON, CSV-bundle ZIP and manifests render from it.

## Data flow (import)
source (read-only) → fingerprint (size/mtime) → SHA-256 → streaming copy to `<case>/evidence/<uuid>__<name>` via `.partial` + atomic rename → hash copy → compare → evidence + hash-history rows → identification → custody events (×2–3, hash-chained) + audit event → `Verified`/`Mismatch` status.

## Data flow (analysis)
vault copy → `identify_file` → analyzer selection by extension+detected format → each analyzer returns fields/timestamps → metadata rows stored with source → valid timestamps become timeline events (invalid ones recorded as issues) → custody + audit events. Re-analysis replaces tool-generated rows only.

## Evidence storage
`storage/cases/<case-uuid>/evidence/`, `storage/extracted/` (derivatives/uploads), `storage/reports/<case>/`, `storage/exports/`, `storage/logs/`, `storage/forensix.db` (+ WAL). All paths resolve through `config.py`; vault joins use `safe_storage_path` (traversal-proof).

## Security boundaries
Loopback bind by default; parameterized SQL only; SQLite opened `mode=ro`+`query_only`; ZIP listing only with limits; text previews escaped; evidence never executed; file-size caps from `config.py`.

## Scalability notes
Chunked hashing/copying, pagination-friendly list queries with indexes on case/sha256/status/dates, no whole-file RAM loads, Streamlit forms for heavy actions. Background jobs are recorded (`analysis_jobs`) but run synchronously in-page with progress — see ROADMAP.
