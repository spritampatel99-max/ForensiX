# Testing

```powershell
.\.venv\Scripts\Activate.ps1
python -m pytest tests -q
python -m pytest tests --cov=core --cov=analyzers --cov-report=term-missing -q
```
Windows one-click: `scripts\run_tests.bat`. Tests run against a **temporary** storage/DB (see `tests/conftest.py`) with synthetic fixtures only — real evidence is never touched.

| File | Covers |
|---|---|
| `test_hash_engine.py` | Known SHA-256/MD5 digests, empty files, missing files, digest comparison, folder manifests, bad algorithms |
| `test_evidence_import.py` | Single/folder import, source unchanged, duplicate content, preview |
| `test_integrity.py` | Re-verification passes; missing vault copy → Failed |
| `test_metadata.py` | Signature mismatch (fake .jpg PDF), text ID, full pipeline, malformed image handled |
| `test_timeline.py` | Aware→UTC conversion, naive handling, invalid rejected, add/list |
| `test_custody.py` | Chain valid after import; tampered description detected |
| `test_reports.py` | PDF/HTML/JSON/CSV generation, hash presence, escaping, manifest bundle |
| `test_security.py` | Path traversal blocked, ZIP traversal flagged (not extracted), SQLite preview rejects injected SQL, CSV formula escaping |

| `test_upgrades.py` | LNK/Prefetch/hive/EVTX parsers, signing+anchoring, vault crypto round-trip, parallel hashing order, FTS search, pagination, background jobs |
| `test_nvidia_ai.py` | NVIDIA client with mocked HTTP (request shape, error mapping, context contains no file contents) |

Latest verified run: **45 passed**. CI runs the same suite on GitHub Actions (`.github/workflows/ci.yml`).
