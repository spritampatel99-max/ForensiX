# Database Schema

SQLite via SQLAlchemy (WAL, foreign keys on). All timestamps are naive **UTC**; original timestamp strings are stored alongside where relevant. UUID primary keys for cases/evidence/notes/jobs/reports; every table carries `created_at`/`updated_at` or an explicit event time. `is_demo` flags synthetic records for safe reset.

| Table | Key columns | Purpose |
|---|---|---|
| `cases` | id, case_number (unique), title, status, priority, investigator, organization, reference_number, investigation_start, tags | Investigation register |
| `evidence` | id, case_id FK, evidence_number (unique per case), original/stored filename & path, extension, detected_format, mime, size, sha256, sha512, imported_at, source timestamps, import/verification status | Vault inventory |
| `evidence_hashes` | evidence_id FK, algorithm, digest, source (import_source/import_copy/reverify), computed_at, duration_ms | Hash history |
| `metadata_records` | evidence_id FK, category, key, value, source, note | Extracted fields with provenance |
| `timeline_events` | id, case_id FK, evidence_id FK?, original_timestamp, normalized_utc, quality, source, method, category, confidence | UTC events |
| `custody_events` | id, case_id, evidence_id?, event_type, operator, occurred_at, source/destination, hash info, previous_hash, event_hash | Hash-chained custody |
| `investigation_notes` | id, case_id, evidence_id?, title, description, author, category, include_in_report | Analyst-authored notes |
| `note_revisions` | note_id FK, previous title/description/category, edited_by/at | Edit history |
| `analysis_jobs` / `analysis_results` | case/evidence FK, job_type, status, times, error / result JSON payload | Analysis audit |
| `generated_reports` | case_id FK, type, format, path, sha256, size, generated_by | Export register |
| `audit_events` | id, case_id?, event_type, actor, description, payload_json, previous_hash, event_hash | Global hash-chained audit |
| `application_settings` | key, value | Operator/org/timezone/demo/backup prefs |

Indexes: case_number, status, priority; evidence case/extension/format/sha256/status; metadata evidence+key; timeline case+time/category; custody case/evidence/type/time; audit type/time. Deletes: evidence cascades hashes/metadata; case rows restrict evidence deletion (archive instead); note revisions cascade. Schema creation is additive (`create_all`) — upgrades never drop data. Backups: Settings → *Back up database now* (SQLite online-backup API → `storage/backups/`).
