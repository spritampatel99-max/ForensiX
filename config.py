"""
ForensiX central configuration.

Everything that controls paths, limits and network binding lives here so the
rest of the application never hardcodes locations.  Values can be overridden
with environment variables (see .env.example) but the application is designed
to work with zero configuration.
"""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "ForensiX"
APP_SUBTITLE = "Digital Forensics Investigation Toolkit"
VERSION = "1.1.0"
RELEASE_DATE = "2026-12-11"

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = Path(os.environ.get("FORENSIX_STORAGE", BASE_DIR / "storage")).resolve()

CASES_DIR = STORAGE_DIR / "cases"
EVIDENCE_DIR = STORAGE_DIR / "evidence"
EXTRACTED_DIR = STORAGE_DIR / "extracted"
REPORTS_DIR = STORAGE_DIR / "reports"
EXPORTS_DIR = STORAGE_DIR / "exports"
LOGS_DIR = STORAGE_DIR / "logs"
SAMPLE_DIR = BASE_DIR / "sample_data"

DB_PATH = Path(os.environ.get("FORENSIX_DB", STORAGE_DIR / "forensix.db")).resolve()

for _directory in (CASES_DIR, EVIDENCE_DIR, EXTRACTED_DIR, REPORTS_DIR, EXPORTS_DIR, LOGS_DIR):
    _directory.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Network / runtime
# ---------------------------------------------------------------------------
# Local-first by design: the server binds to loopback unless the operator
# explicitly opts into something else.  Binding elsewhere prints a warning.
HOST = os.environ.get("FORENSIX_HOST", "127.0.0.1")
PORT = int(os.environ.get("FORENSIX_PORT", "8501"))
ALLOW_NETWORK_BINDING = os.environ.get("FORENSIX_ALLOW_NETWORK", "false").lower() in {"1", "true", "yes"}

# ---------------------------------------------------------------------------
# Limits (documented in docs/SECURITY.md)
# ---------------------------------------------------------------------------
HASH_CHUNK_SIZE = 1024 * 1024            # 1 MiB streaming reads
HASH_PROGRESS_EVERY = 8 * 1024 * 1024    # progress callback cadence
MAX_PREVIEW_BYTES = 2 * 1024 * 1024      # 2 MiB text preview cap
MAX_IMAGE_PREVIEW_BYTES = 64 * 1024 * 1024
MAX_TEXT_SCAN_BYTES = 32 * 1024 * 1024    # 32 MiB scanned for patterns
MAX_TEXT_LINES_SCAN = 2_000_000
MAX_METADATA_BYTES = 64 * 1024 * 1024    # cap for office/pdf metadata parsing

ZIP_MAX_ENTRIES = 5_000
ZIP_MAX_UNCOMPRESSED = 4 * 1024 * 1024 * 1024   # 4 GiB
ZIP_MAX_RATIO = 100                              # compression-ratio guard

MAX_IMPORT_FILES = 50_000
MAX_TABLE_PREVIEW_ROWS = 50
SQLITE_PREVIEW_BYTES = 512 * 1024 * 1024         # refuse to parse huge DBs in-UI

# Timestamp formats accepted by the timeline engine (documented order).
TIMESTAMP_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%Y:%m:%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%a, %d %b %Y %H:%M:%S %z",
)

# ---------------------------------------------------------------------------
# Application constants
# ---------------------------------------------------------------------------
CASE_STATUSES = ["Open", "In Progress", "Under Review", "Completed", "Archived"]
CASE_PRIORITIES = ["Low", "Medium", "High", "Critical"]
NOTE_TYPES = [
    "Observation",
    "Technical Finding",
    "Hypothesis",
    "Analyst Comment",
    "Question",
    "Limitation",
    "Conclusion",
]
IMPORT_STATUSES = ["imported", "verified", "failed", "review_required"]
VERIFICATION_STATUSES = ["Verified", "Mismatch", "Unverified", "Failed", "Pending"]

DISCLAIMER = (
    "ForensiX documents observations made by an analyst using this tool. It is not a "
    "certified forensic system and this output is not, by itself, proof of authenticity "
    "or legal admissibility."
)

# ---------------------------------------------------------------------------
# Simple .env loader (no extra dependency).  Existing environment wins.
# ---------------------------------------------------------------------------
def load_dotenv(path: Path | None = None) -> None:
    path = path or BASE_DIR / ".env"
    if not path.exists():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)
    except OSError:
        # Configuration must never crash startup; report through the logs.
        return


def ensure_directories() -> None:
    """Create storage folders on demand (safe to call repeatedly)."""
    for directory in (CASES_DIR, EVIDENCE_DIR, EXTRACTED_DIR, REPORTS_DIR, EXPORTS_DIR, LOGS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
