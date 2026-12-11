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

## v1.1 upgrades (completed)
- Background analysis jobs with progress/cancel (Settings → Background jobs), DB migrations (additive versioned runner), FTS5 evidence search, DB pagination, parallel folder hashing
- Windows artefacts: LNK, Prefetch (uncompressed; compressed noted honestly), EVTX via python-evtx, registry hive nk-scan
- Security: HMAC-signed manifests + audit anchoring, AES-GCM encrypted evidence derivatives, NVIDIA AI Help (optional, metadata-only context)
- CI (GitHub Actions), Dockerfile, PyInstaller script, real screenshots

## Next
- Prefetch LZXPRESS decompression; full hive value/path reconstruction; disk-image (.dd/.e01) evidence ingest with segment manifests
- Email attachment hash pre-screening (hash-only listing already; AV integration intentionally out of scope)

## Known limitations
- File-level copying only — no disk/memory imaging, deleted-file recovery or carving
- Small documented signature table; unknown formats stay unknown
- SQLite local hash chain is tamper-evident, not tamper-proof
- No multi-user auth/network hardening (loopback tool by design)
