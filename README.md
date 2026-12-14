# ForensiX — Digital Forensics Investigation Toolkit

[![Version 1.2.0](https://img.shields.io/badge/Version-1.2.0-blue.svg)](#)
[![Tests: 101 passing](https://img.shields.io/badge/Tests-101%20passing-brightgreen.svg)](#testing)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-yellow.svg)](#quick-start--cli-any-platform-v120)
[![Local-first](https://img.shields.io/badge/Local--first-offline-success.svg)](#)

**ForensiX** is a professional, **local-first** digital forensics investigation platform — a headless **CLI** (with an optional localhost viewer) plus a Streamlit web UI, on Windows, Linux or macOS. It helps students, beginners, investigators and security researchers organise cases, preserve evidence with cryptographic integrity, analyse files and metadata, build timelines, and produce professional forensic reports — entirely offline, on your own machine.

> ⚠️ ForensiX is an educational / investigative toolkit built on file-level evidence handling. It is **not** certified, court-approved, or a substitute for forensic disk-imaging hardware/software (e.g. FTK Imager, EnCase). File copying is not bit-for-bit acquisition. Read `docs/FORENSIC_METHODOLOGY.md` and `docs/SECURITY.md` before relying on output.

## Features

| Module | What it does |
|---|---|
| **Dashboard** | Live case/evidence/integrity statistics and charts from the real database (demo data labelled & excludable) |
| **Cases** | Create/edit/archive cases, search & filter, case workspace with evidence, activity and JSON export |
| **Evidence Manager** | Import single files, multiple files, folders or browser uploads. Streaming copy into a vault, SHA-256 before/after, verification status, custody events, safe read-only viewer |
| **Hashing Laboratory** | SHA-256 / SHA-512 (+ legacy MD5/SHA-1 clearly labelled weak), folder manifests, digest comparison, multi-evidence hashing with exports |
| **File Analysis** | Signature-based identification (documented table), extension/format mismatch warnings, hex header dump |
| **Metadata Explorer** | Image EXIF (GPS warned), PDF, Office OOXML, EML headers/attachments, ZIP listing (traversal/ZIP-bomb guarded), read-only SQLite + browser artefacts, text/log/CSV/JSON/XML |
| **Timeline Explorer** | UTC-normalised events with original values & quality flags (aware/naive/date-only), Plotly chart, filters, CSV/JSON export, analyst events |
| **Duplicate Detection** | SHA-256 duplicate groups with CSV/JSON export — never auto-deletes |
| **Chain of Custody** | Hash-chained events (canonical JSON + previous hash), chain verification, manual transfer events, CSV/JSON export |
| **Investigation Notes** | Observation / Finding / Hypothesis / Conclusion etc., separated from automated facts, edit history, report inclusion toggle |
| **Reports & Exports** | PDF, HTML, JSON, CSV-bundle (ZIP of CSVs + manifest), SHA-256 manifests. Preview before generating |
| **Search** | Global search across cases, evidence, metadata, notes, timeline (FTS5-accelerated evidence search) |
| **AI Help (NVIDIA)** | Optional AI assistant (NVIDIA NIM, off by default). Sends only your question + case counts — never evidence contents. Works fully offline without a key |
| **CLI + Localhost Viewer (v1.2)** | Headless `forensix` CLI over the same core: case/evidence/hash/timeline/duplicates/custody/search/report/stats with `--json` output — data saved in local device files (SQLite + vault + reports). `forensix serve` shows it all at `http://127.0.0.1:8765` — a read-only viewer plus an interactive **Console** (`/console`) with API-backed verify/analyze/hash/report actions (see [`docs/FRONTEND_UPGRADE.md`](docs/FRONTEND_UPGRADE.md), screenshot below). See [`docs/CLI_UPGRADE.md`](docs/CLI_UPGRADE.md) for the CLI analysis |
| **v1.1 upgrades** | Windows artefacts (LNK/Prefetch/EVTX/registry), background analysis jobs with cancel, DB-level pagination, parallel folder hashing, HMAC-signed manifests + audit anchoring, AES-GCM encrypted evidence copies, schema migrations, CI, Docker/PyInstaller scripts |
| **Settings** | Operator, display timezone, demo toggle, one-click DB backup, audit/custody verification, storage stats |

Core principles: originals are never modified or executed · analysis is read-only against vault copies · unknown/malformed values are reported honestly, never invented · localhost-only by default · no telemetry, no cloud.

## Quick start — CLI (any platform, v1.2.0+)

The CLI is the headless twin of the UI: all data is saved **on this device**
(SQLite database + evidence vault + report files under `./storage/`, or
$FORENSIX_STORAGE), and `forensix serve` shows it on localhost — no
Streamlit needed.

```bash
pip install -r requirements-cli.txt     # headless deps only (or: pip install .)
forensix init
forensix case create "Warehouse theft" --case-number FX-2026-0042 --investigator Priya
forensix evidence import FX-2026-0042 ~/evidence/photos --operator priya
forensix evidence analyze --case FX-2026-0042
forensix evidence verify  --case FX-2026-0042
forensix report FX-2026-0042 --format html
forensix serve                          # http://127.0.0.1:8765 — read-only local viewer
```

Add `--json` to any command for scripting. See
[`docs/CLI_UPGRADE.md`](docs/CLI_UPGRADE.md) for the full analysis
(pros/cons/issues found) behind this upgrade.

### CLI command reference

| Command | What it does |
|---|---|
| `forensix init` | Create the local database + storage files on this device |
| `forensix case create "<title>"` / `case list` | Create and list cases |
| `forensix evidence import <case> <path…>` | Copy files/folders into the vault, hash before/after |
| `forensix evidence analyze/verify (--case \| <id>)` | Extract metadata & timeline events · re-hash vault copies (exit 1 on mismatch) |
| `forensix hash <file\|folder> [--manifest F]` | Standalone hashing, no database needed |
| `forensix timeline/duplicates/custody <case>` | Exports (CSV/JSON) + custody-chain verdict |
| `forensix search <query>` · `forensix stats` | Global search · dashboard totals |
| `forensix report <case> --format html\|pdf\|json\|csv` | Generate a report file + SHA-256 manifest |
| `forensix serve [--port 8765]` | Read-only localhost viewer (loopback-only by default) |

Exit codes: `0` ok · `1` completed with issues · `2` usage/resolution error.
Works anywhere as `python -m cli …` too.

## Quick start (Windows)

Requires **Python 3.12+** (the CLI above works on 3.10+).

```bat
scripts\setup_windows.bat
scripts\run_windows.bat
```

Then open **http://127.0.0.1:8501**.

Manual (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -c "from database import db; db.init_db()"
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

### Try the demonstration case

```powershell
.\.venv\Scripts\Activate.ps1
python -m scripts.generate_demo_data
```

This creates a clearly-labelled synthetic case (`FX-DEMO-2026-001`) with a JPEG+EXIF, PNG, PDF, text log, CSV, JSON, EML, ZIP, SQLite DB, a signature-mismatch file and duplicates. Remove it later from **Settings → Remove all demonstration data** (real cases are untouched).

## Example workflow

1. **Cases → Create case** (title, investigator, priority, start date).
2. **Evidence Manager → Import**: enter a folder path → Preview (file count, size, types, symlinks skipped) → confirm → **Import evidence**. Originals stay untouched; each copy is hashed before/after and recorded as *Verified* or flagged.
3. **Evidence Manager → Inventory → Analyze all** to extract metadata and build timeline events automatically.
4. **File Analysis** to check signature mismatches · **Timeline Explorer** to review/filter events · **Duplicate Detection** for identical content.
5. **Investigation Notes** to record observations/hypotheses/conclusions (separate from auto-extracted facts).
6. **Chain of Custody** to verify the hash chain, then **Reports & Exports** — preview, generate a PDF/HTML/JSON/CSV report plus a SHA-256 manifest.
7. **Hashing Laboratory / Evidence → Re-verify** at any time to re-check vault integrity.

## Screenshots

![Localhost viewer](screenshots/localhost-viewer.png)

![Dashboard](screenshots/dashboard.png)
![Cases](screenshots/cases.png)
![AI Help (NVIDIA)](screenshots/ai_help.png)

Captured from the running app on the labelled demonstration dataset. Deep-link any page with `?page=Cases`, `?page=Dashboard`, `?page=AI%20Help%20(NVIDIA)`, etc.

## Technology

Python 3.10+ (UI tested on 3.12) · CLI: SQLAlchemy/SQLite, Pillow + ExifRead, PyMuPDF, Jinja2, ReportLab, cryptography · UI extras: Streamlit, Pandas/Plotly (`pip install .[ui]`). No Docker, cloud account or API keys required for core use.

## Testing

```bat
scripts\run_tests.bat
```
or
```powershell
python -m pytest tests -q
python -m pytest tests --cov=core --cov=analyzers -q
```

101 tests (including a 10-round CLI difficulty ladder run 5x = 50 executions in `tests/test_cli_ladder.py`, plus CLI + localhost-viewer end-to-end tests in `tests/test_cli.py`), cross-platform. Tests use temporary directories and synthetic fixtures only — never real evidence. See `docs/TESTING.md`.

## Project layout

```
app.py config.py
cli/         headless CLI (main.py) + stdlib localhost viewer (server.py) — v1.2
core/        case & evidence managers, hash engine, integrity, custody/audit,
             file identifier, metadata engine, timeline, duplicates, search, notes
analyzers/   image, pdf, office, email, archive, sqlite, text, browser artefacts
database/    SQLAlchemy models + engine (cases, evidence, hashes, metadata,
             timeline, custody, notes, jobs, reports, audit, settings)
reports/     PDF (ReportLab), HTML (Jinja2), JSON/CSV bundle, manifests
ui/          one module per page + components/theme.py (dark forensic theme)
storage/     cases/ evidence/ extracted/ reports/ exports/ logs/  (local, git-ignored)
tests/  docs/  scripts/ (setup/run/test .bat, demo generator, verify_installation)
```

## Documentation

- `docs/USER_GUIDE.md` — step-by-step for every module
- `docs/ARCHITECTURE.md` — components, data flow, DB design
- `docs/FORENSIC_METHODOLOGY.md` — preservation, hashing, timestamps, limits
- `docs/SECURITY.md` — threat model & controls
- `docs/DATABASE_SCHEMA.md` — tables & relationships
- `docs/TESTING.md` — test coverage areas & commands
- `docs/CLI_UPGRADE.md` — v1.2 analysis: pros/cons/issues found and the CLI upgrade
- `docs/INSTALLATION.md` — Windows setup in detail
- `docs/ROADMAP.md` — done / next / known limitations

## Limitations (honest list)

- File-level copy ≠ forensic disk image (no deleted-data/slack/raw-sector capture).
- Signature table covers common formats only; unknown files are reported unknown.
- Filesystem timestamp meaning varies by OS; naive timestamps keep their uncertainty.
- Office/email/image metadata is self-reported and forgeable.
- Local SQLite hash chain is tamper-**evident**, not tamper-proof.
- No live-memory, disk-imaging, registry-hive or carving modules (see ROADMAP).
- The CLI localhost viewer is read-only by design; interactive editing lives in the Streamlit UI. CLI analysis runs synchronously (batch large folders).

## License

MIT — see `LICENSE`. Use only on evidence you are authorised to examine.
