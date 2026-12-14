# ForensiX analysis & CLI upgrade (2026-12-14, v1.2.0)

## Verdict before the upgrade

ForensiX had a strong forensic core trapped inside a browser-only UI.
All investigation actions required clicking through Streamlit pages;
there was no scriptable, headless, or automatable way to run an
investigation end-to-end.

## What was already good (kept, reused by the CLI)

| Strength | Evidence |
|---|---|
| Evidence integrity by design | Streaming SHA-256 before/after copy into a vault, verification status machine, mismatches flagged (`core/evidence_manager.py`, `core/integrity_checker.py`) |
| Hash-chained custody + audit | Canonical-JSON hash chains with verification (`core/audit_logger.py`, `core/chain_of_custody.py`) |
| Safe parsing | ZIP traversal/ratio guards, read-only SQLite preview, preview byte caps (`config.py`, `analyzers/`) |
| Honest output | Demo data flagged `is_demo` and separable; unknowns reported, never invented; disclaimer in reports |
| Local-first defaults | SQLite WAL on device, loopback binding, no telemetry/cloud |
| Clean core/UI split | `core/`, `database/`, `reports/`, `analyzers/` import no Streamlit/pandas/plotly — verified by grep, which made the CLI possible without restructuring |
| Tests | 45 pytest tests passing before the upgrade (still passing after) |

## Issues & cons found

| # | Issue | Severity | Status |
|---|---|---|---|
| 1 | **No CLI/headless entry point.** Every operation required the Streamlit UI (`app.py` + 15 UI pages, ~3,300 lines). No scripting, no CI-driven investigations, no use on a headless lab box. | High | **Fixed** — `cli/` package (below) |
| 2 | **All-or-nothing dependencies.** `requirements.txt` forces Streamlit+pandas+plotly (~100 MB+) even to hash a file. | Medium | **Fixed** — `requirements-cli.txt` + pyproject core deps; UI extras moved to the `ui` extra |
| 3 | **LIKE wildcard injection in search.** User text was interpolated into `ILIKE '%…%'` unescaped in 5 modules (search, evidence list, case list, timeline, notes): searching `%` matched everything, `_` matched any char. | Medium (correctness) | **Fixed** — escape `\`/`%`/`_` + `ESCAPE '\'` at all 39 sites; regression test `test_search_percent_is_literal_not_wildcard` |
| 4 | **Data location tied to repo checkout.** Default DB/storage lived inside the repo dir; moving/deleting the checkout moved the evidence. | Medium | **Mitigated** — CLI documents `FORENSIX_STORAGE`/`FORENSIX_DB` device-file locations; `init` prints exact paths |
| 5 | **Windows-first ergonomics.** Setup/run/build scripts are `.bat`; README quickstart is Windows-only despite cross-platform code. | Low | **Mitigated** — CLI is platform-neutral (`python -m cli`, `forensix` console script); analysis recorded here |
| 6 | **`config.py` creates storage dirs at import time.** Any import (even `--help` in tools) touches the filesystem. | Low | Noted, left as-is (documented behaviour; CLI honours env overrides set before launch) |
| 7 | **Python 3.12+ required** (README), heavy single-purpose stack for a toolkit whose core is stdlib+SQLAlchemy. | Low | CLI path needs ≥3.10 (`from __future__ import annotations` throughout) |

## The upgrade (v1.2.0)

### CLI — `cli/main.py` (`python -m cli …` or the `forensix` command)

Data is saved **on the device** in local files: SQLite database
(`FORENSIX_DB`, default `<storage>/forensix.db`), evidence vault copies
under `<storage>/cases/<case_id>/evidence/`, generated reports under
`<storage>/reports/`. Nothing leaves the machine.

```bash
pip install -r requirements-cli.txt      # headless deps only, or: pip install .
forensix init
forensix case create "Warehouse theft" --case-number FX-2026-0042 --investigator Priya
forensix evidence import FX-2026-0042 ~/evidence/photos --operator priya
forensix evidence analyze --case FX-2026-0042
forensix evidence verify  --case FX-2026-0042        # exit 1 if anything mismatches
forensix timeline FX-2026-0042 --format csv --out timeline.csv
forensix duplicates FX-2026-0042 --format json
forensix custody FX-2026-0042                        # chain verification verdict
forensix search "invoice"
forensix report FX-2026-0042 --format html           # pdf/json/csv also supported
forensix hash ~/evidence/disk.img --manifest MANIFEST.txt   # no DB needed
forensix --json stats                                # scriptable everywhere
```

Exit codes: `0` ok · `1` completed with issues (import warnings, unverified
evidence, broken custody chain) · `2` usage/resolution error.

### Localhost viewer — `cli/server.py` (`forensix serve`)

`forensix serve [--host 127.0.0.1] [--port 8765]` starts a **stdlib-only,
read-only** web viewer on localhost showing the dashboard, cases, evidence
(with hashes + extracted metadata), custody-chain status, timeline and
search — straight from the device files. GET-only (no mutation endpoints),
all output HTML-escaped, and non-loopback binding requires an explicit
`--allow-network`. The Streamlit UI (`app.py`) is unchanged and remains
available for the full interactive experience.

### Tests

`tests/test_cli.py` (5 tests): full CLI workflow (create → import → analyze
→ verify → search → timeline/custody/report files), standalone hashing,
live localhost viewer (200s + 404), non-loopback refusal, and the
LIKE-wildcard regression. Suite: **100 passed** (incl. the 10-round CLI ladder run 5x = 50 executions, `tests/test_cli_ladder.py`).

## Remaining cons / honest limits

- Localhost viewer is intentionally read-only and plain (no charts);
  interactive work still uses Streamlit. It is a viewing/reporting surface,
  not a second editor.
- CLI `analyze` runs synchronously (no background jobs/cancel in terminal);
  large folders should be imported in batches.
- Still not a certified forensic acquisition tool — file-level copies only,
  same disclaimer as the UI (`docs/FORENSIC_METHODOLOGY.md`).
- `config.py` import-time directory creation (issue 6) remains by design.
