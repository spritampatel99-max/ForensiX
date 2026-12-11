# ForensiX User Guide

## Dashboard
Shows totals computed live from the database: cases (total/active/closed), evidence count & size, verified vs failed/unverified, reports, pending jobs, charts (imports in last 30 days, integrity donut, evidence types, case status, file-size buckets) and recent audit activity. Toggle demo data in the sidebar to exclude labelled synthetic records.

## Creating a case
Cases tab → **Create case**: title (required), investigator, organisation, reference number, priority, status, start date, tags, description, notes. A human case number (`FX-YYYY-NNNN`) is generated automatically and never reused; internally a UUID is used. Open a case from the register or the sidebar **Active case** picker — most modules operate on the active case.

## Importing evidence
Evidence Manager → **Import evidence**:
1. Choose *Local path* (folder and/or file paths, one per line) or *Browser upload*.
2. Click **Preview import** — review file count, total size, types, unreadable files and skipped symlinks.
3. Tick the authorisation confirmation, optionally add an acquisition note, then **Import evidence**.
Progress is shown per file. Each file is hashed (SHA-256), streaming-copied into `storage/cases/<case>/evidence/`, hashed again and compared; results: `Verified`, `Mismatch`, `Failed` or `review_required` imports are flagged with issues listed. Originals are only read — never renamed, executed or modified. Symlinks are not followed and errors are never silently skipped.

## Hashing
Hashing Laboratory: hash vault evidence (multi-select, SHA-256/SHA-512; MD5/SHA-1 labelled legacy-only), hash a local file/folder with progress and downloadable manifests, or compare two digests/evidence records. A match means identical observed bytes — not proven origin.

## File Analysis
Select evidence or a local path → **Identify**. You get detected format/MIME, confidence, method, expected extensions, a red mismatch warning when extension and signature disagree (e.g. `report.jpg` that is really a PDF), and a hex header dump. The full signature table is shown in the reference tab.

## Metadata Explorer
Select evidence → **Run / refresh analysis**. Tool-generated metadata is replaced (analyst notes are not) and grouped by category (general, image, pdf, office, email, archive, database, browser, text) with source per field. GPS findings warn before export. Folders of evidence can be analysed from Evidence → Inventory → *Run metadata extraction for all*.
- Images: dimensions, camera/lens/software, EXIF dates, exposure/ISO/aperture/focal length, GPS (warned).
- PDFs: title/author/creator/producer/dates/pages/encryption.
- Office: core + app properties from `docProps` (macros flagged, never run).
- Email: headers, Received chain, attachments listed (extraction creates new derivative evidence only on explicit action).
- ZIP: listing only, with entry-count/size/ratio limits and traversal/encryption/duplicate warnings.
- SQLite: read-only tables/columns/counts and validated table previews (no arbitrary SQL).
- Text/logs: encoding, line/character counts, severity tokens, low-confidence timestamp patterns, JSON/XML/CSV structure.

## Safe viewer
Evidence Manager → **Safe viewer**: images render as images, PDFs as page images (actions never executed), text/CSV/JSON/XML as escaped text/tables, EML headers as a table, ZIP as a listing, SQLite as a limited read-only preview. Large/unsupported files show guidance instead of crashing.

## Timeline Explorer
Events come from filesystem timestamps, EXIF/PDF/Office/email dates, log patterns (Low confidence) and analyst entries. All normalised timestamps are stored in UTC with the original string and quality (`aware`/`naive`/`date-only`) preserved. Filter by search/category/evidence/date range, toggle chronological order, view the Plotly chart, group by day, export CSV/JSON, or add an analyst event (invalid dates are rejected, never invented).

## Duplicate Detection
Groups evidence by identical SHA-256 with sizes and paths. Export CSV/JSON. Nothing is deleted automatically.

## Chain of Custody
Every import/hash/analysis/export creates a hash-chained event. The page verifies the chain on load (failures are shown in red), filters by type/evidence, exports CSV/JSON, and lets you record manual events such as transfers. Remember: tamper-evident ≠ tamper-proof on a local DB.

## Investigation Notes
Create notes typed as Observation, Technical Finding, Hypothesis, Analyst Comment, Question, Limitation or Conclusion; link to evidence; choose whether they appear in reports. Edits keep a revision history. Keep hypotheses clearly labelled as interpretations.

## Reports & Exports
Reports & Exports → choose scope (full case, selected evidence, metadata/timeline/custody/manifest only), enter scope/objectives/conclusion text, **Preview** (rendered HTML), then generate **PDF / HTML / JSON / CSV-bundle**. Every report includes evidence hashes, methodology, integrity & identification/metadata/timeline/duplicates/custody findings, analyst notes, limitations, environment and a SHA-256 manifest appendix — plus the disclaimer that it documents observations, not proof of authenticity. Generated reports are listed with download buttons.

## Search
Search page searches case/evidence/metadata/note/timeline text with a per-category hit count. Scope to the active case or all cases.

## Windows artefacts
Importing `.lnk`, `.pf`, `.evtx` or a registry hive (SYSTEM/SOFTWARE/…) automatically runs the Windows analyser: LNK target path + StringData, Prefetch exe name/run count/last-run (compressed Win10+ payloads are flagged, not silently skipped), EVTX EventIDs/channels/timestamps (first 250 sampled), hive key names + last-write times (Low confidence scan). Their timestamps flow into the Timeline.

## Background jobs & pagination
Evidence → Inventory offers paginated results (page size/page controls, DB-level) and **Run in background** for case-wide extraction. Track or cancel jobs in Settings → Background jobs. Folder hashing in the Hashing Laboratory runs 4-way parallel with stable manifest order.

## Signing, anchoring & encryption
Generated hash manifests ship with HMAC `.sig.json` sidecars (local key; set `FORENSIX_SIGNING_KEY` to control it). Settings lets you download a signed **audit anchor** (custody/audit head hashes) to store outside ForensiX. Evidence detail → *Encrypt a copy* creates an AES-GCM (PBKDF2) encrypted derivative and round-trip-verifies its SHA-256; the vault original is never encrypted in place.

## AI Help (NVIDIA, optional)
Sidebar → **AI Help (NVIDIA)**. Set `FORENSIX_NVIDIA_API_KEY` (free key from build.nvidia.com) or paste a session-only key. Click **Ask** and only your question (+ optional case title/status/counts) is sent — never evidence contents, bytes or paths. Test connection diagnoses 401/403/404/429. Everything works offline without it.

## Settings
Operator name, organisation, display timezone, demo-data toggle, storage sizes, one-click SQLite backup, audit/custody chain status, audit anchoring, background jobs, and demo-data generation/removal (demo only — real data untouched).
