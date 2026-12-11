"""Lightweight versioned schema migrations (additive, idempotent).

ForensiX intentionally avoids an Alembic dependency for a single-file SQLite
database: each step is a named, ordered callable that only *adds* structures
(IF NOT EXISTS).  Applied versions are recorded in application_settings
(`schema_version`).  Downgrades are not attempted — restore from backup.
"""

from __future__ import annotations

import logging
from typing import Callable

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger("forensix.migrations")
CURRENT_VERSION = 3


def _v2_indexes(session: Session) -> None:
    for stmt in (
        "CREATE INDEX IF NOT EXISTS ix_cases_status_created ON cases(status, created_at)",
        "CREATE INDEX IF NOT EXISTS ix_evidence_sha256_case ON evidence(sha256, case_id)",
        "CREATE INDEX IF NOT EXISTS ix_custody_case_time ON custody_events(case_id, occurred_at)",
    ):
        session.execute(text(stmt))


def _v3_fts(session: Session) -> None:
    """FTS5 full-text index over evidence text columns (external content)."""
    session.execute(text(
        "CREATE VIRTUAL TABLE IF NOT EXISTS evidence_fts USING fts5("
        "original_filename, sha256, tags, description, detected_format, "
        "content='evidence', content_rowid='rowid')"
    ))
    session.execute(text(
        "CREATE TRIGGER IF NOT EXISTS evidence_fts_ai AFTER INSERT ON evidence BEGIN "
        "INSERT INTO evidence_fts(rowid, original_filename, sha256, tags, description, detected_format) "
        "VALUES (new.rowid, new.original_filename, new.sha256, new.tags, new.description, new.detected_format); END"
    ))
    session.execute(text(
        "CREATE TRIGGER IF NOT EXISTS evidence_fts_ad AFTER DELETE ON evidence BEGIN "
        "INSERT INTO evidence_fts(evidence_fts, rowid, original_filename, sha256, tags, description, detected_format) "
        "VALUES ('delete', old.rowid, old.original_filename, old.sha256, old.tags, old.description, old.detected_format); END"
    ))
    session.execute(text(
        "CREATE TRIGGER IF NOT EXISTS evidence_fts_au AFTER UPDATE OF original_filename, sha256, tags, description, detected_format ON evidence BEGIN "
        "INSERT INTO evidence_fts(evidence_fts, rowid, original_filename, sha256, tags, description, detected_format) "
        "VALUES ('delete', old.rowid, old.original_filename, old.sha256, old.tags, old.description, old.detected_format); "
        "INSERT INTO evidence_fts(rowid, original_filename, sha256, tags, description, detected_format) "
        "VALUES (new.rowid, new.original_filename, new.sha256, new.tags, new.description, new.detected_format); END"
    ))
    session.execute(text("INSERT INTO evidence_fts(evidence_fts) VALUES ('rebuild')"))


MIGRATIONS: list[tuple[int, str, Callable[[Session], None]]] = [
    (2, "additional indexes", _v2_indexes),
    (3, "evidence FTS5 index", _v3_fts),
]


def run_migrations(session: Session) -> int:
    """Apply pending migrations; returns resulting schema version."""
    from database.models import AppSetting
    from core.timeutil import utcnow

    row = session.get(AppSetting, "schema_version")
    current = int(row.value) if row and str(row.value).isdigit() else 1
    if row is None:
        session.add(AppSetting(key="schema_version", value="1"))
        current = 1
    session.flush()
    for version, name, fn in MIGRATIONS:
        if version <= current:
            continue
        try:
            fn(session)
            session.flush()
            setting = session.get(AppSetting, "schema_version")
            setting.value = str(version)
            setting.updated_at = utcnow()
            session.flush()
            current = version
            logger.info("Applied migration v%s (%s)", version, name)
        except Exception as exc:  # never destroy data on migration failure
            logger.error("Migration v%s (%s) failed, schema left at v%s: %s", version, name, current, exc)
            session.rollback()
            break
    return current
