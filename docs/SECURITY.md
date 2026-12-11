# Security

## Threat model
Adversaries/accidents considered: malicious or malformed evidence files (polyglots, ZIP bombs, traversal entries, macro documents, HTML/script content, oversized files); accidental evidence modification; casual tampering with records; information disclosure via reports/logs/network exposure. Out of scope: a fully compromised OS/admin account, legal admissibility, and protection against an attacker who controls the machine.

## Controls
- **Local-first:** binds `127.0.0.1:8501` by default; a non-loopback bind prints a warning. No telemetry, no cloud calls, no API keys, no hardcoded secrets.
- **Evidence safety:** originals read-only; vault writes via `.partial` + atomic rename, never overwrite; `safe_storage_path` rejects traversal; symlinks never followed at import; chunked I/O everywhere.
- **Parsing safety:** analyzers catch malformed input and record errors; ZIPs are listed only with entry/size/ratio caps and traversal/encryption detection; Office macros and PDF actions are flagged, never executed; email HTML is never rendered active; text previews are escaped plain text.
- **Database:** SQLAlchemy parameterized queries only; SQLite evidence opened `mode=ro` + `PRAGMA query_only=ON`; table previews validate names against `sqlite_master` and use `LIMIT`; no arbitrary SQL anywhere.
- **Exports:** CSV cells are formula-injection neutralised; HTML reports are Jinja2-autoescaped; report outputs are confined to the reports storage tree via generated filenames.
- **Limits (`config.py`):** preview 2 MiB, image preview 64 MiB, text scan 32 MiB, ZIP 5,000 entries / 4 GiB / 100:1, import 50,000 files.
- **Logging:** technical logs stay in `storage/logs/`; UI errors avoid absolute paths. Back up the database from Settings (`storage/backups/`).
- **Signing/anchoring:** manifests carry HMAC-SHA256 sidecars; Settings exports a signed audit anchor (head hashes) to store externally. Local-key HMAC is tamper-evidence, not a qualified signature.
- **Vault encryption:** optional AES-GCM + PBKDF2(480k) encrypted derivatives; passwords are never stored. Wrong password/tampering fails GCM authentication.
- **NVIDIA AI (opt-in):** only a user-typed question + caller-built case-level counts leave the machine, only on explicit Ask, to `integrate.api.nvidia.com`. Keys come from env/session memory only — never the DB/disk. Evidence bytes/paths are never sent by construction.

## Known limitations
- Anyone with local admin/filesystem access can alter the DB, vault or code; the hash chain detects stored-event edits but cannot prevent them.
- Streamlit is a local dev server — do not expose it to a network or reverse-proxy it publicly without authentication/TLS controls (not provided).
- Signature identification cannot label every format; treat "unknown" as unexamined, not safe.
- GPS/location fields and email headers in exports may disclose sensitive data — review reports before sharing.
