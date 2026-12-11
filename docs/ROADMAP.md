# Roadmap

## Completed (v1.0)
- Case management (create/edit/archive/search/export, safe delete rules)
- Evidence vault import (files/folders/uploads) with before/after SHA-256, verification, custody
- Hashing laboratory (SHA-256/512, legacy MD5/SHA-1 labelled, folder manifests, comparison)
- Signature identification + extension-mismatch warnings + hex dump
- Metadata: general, image EXIF/GPS, PDF, Office OOXML, EML, ZIP listing, SQLite + browser artefacts, text/log/CSV/JSON/XML
- Timeline (UTC + quality flags, filters, Plotly, exports, analyst events)
- Duplicate detection, hash-chained custody + audit, notes with revisions, global search
- Safe viewer, reports (PDF/HTML/JSON/CSV + manifests), demo dataset, full test suite, Windows scripts

## In progress / next
- Background analysis jobs with cancellation (currently synchronous with progress)
- DB migration framework (Alembic) once schema evolves beyond additive `create_all`
- Registry hive, browser-cache and Windows-event-log specialised parsers
- Email attachment hash pre-screening (hash-only listing already; AV integration intentionally out of scope)

## Known limitations
- File-level copying only — no disk/memory imaging, deleted-file recovery or carving
- Small documented signature table; unknown formats stay unknown
- SQLite local hash chain is tamper-evident, not tamper-proof
- No multi-user auth/network hardening (loopback tool by design)
