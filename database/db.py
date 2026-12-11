"""Database engine, session handling, initialization and backups."""

from __future__ import annotations

import shutil
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

import config
from core.timeutil import utcnow
from database.models import AppSetting, Base

_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def _configure_sqlite(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


def get_engine():
    global _engine
    if _engine is None:
        config.ensure_directories()
        _engine = create_engine(
            f"sqlite:///{config.DB_PATH.as_posix()}",
            future=True,
            connect_args={"check_same_thread": False, "timeout": 30},
        )
        event.listen(_engine, "connect", _configure_sqlite)
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    global _SessionLocal
    if _SessionLocal is None:
        _SessionLocal = sessionmaker(bind=get_engine(), expire_on_commit=False, future=True)
    return _SessionLocal


def new_session() -> Session:
    return get_session_factory()()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional session: commit on success, roll back on any error."""
    session = new_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db() -> None:
    """Create tables if they do not exist. Never drops data."""
    Base.metadata.create_all(bind=get_engine())
    with session_scope() as session:
        defaults = {
            "organization": "",
            "default_investigator": "",
            "display_timezone": "UTC",
            "demo_data_enabled": "false",
            "last_backup_at": "",
        }
        for key, value in defaults.items():
            if session.get(AppSetting, key) is None:
                session.add(AppSetting(key=key, value=value))
        session.flush()
        # Additive, idempotent migrations (indexes, FTS5). Never drops data.
        try:
            from database.migrations import run_migrations
            run_migrations(session)
        except Exception:
            # A migration failure must not prevent startup on an existing DB;
            # it is logged by the migration runner.
            pass


def get_setting(key: str, default: str = "") -> str:
    with session_scope() as session:
        row = session.get(AppSetting, key)
        return row.value if row else default


def set_setting(key: str, value: str) -> None:
    with session_scope() as session:
        row = session.get(AppSetting, key)
        if row is None:
            session.add(AppSetting(key=key, value=str(value)))
        else:
            row.value = str(value)
            row.updated_at = utcnow()


def all_settings() -> dict[str, str]:
    with session_scope() as session:
        return {row.key: row.value for row in session.scalars(select(AppSetting))}


def backup_database(destination_dir: Path | None = None) -> Path:
    """Copy the live SQLite database, including the WAL sidecar when present.

    Uses SQLite's online backup API through a raw connection for a consistent
    snapshot even while the application is running.
    """
    import sqlite3

    destination_dir = destination_dir or (config.STORAGE_DIR / "backups")
    destination_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = destination_dir / f"forensix_backup_{stamp}.db"

    source = sqlite3.connect(config.DB_PATH)
    try:
        destination = sqlite3.connect(target)
        try:
            source.backup(destination)
        finally:
            destination.close()
    finally:
        source.close()

    set_setting("last_backup_at", utcnow().isoformat())
    return target


def database_stats() -> dict[str, int]:
    return {
        "db_size": config.DB_PATH.stat().st_size if config.DB_PATH.exists() else 0,
    }


def safe_db_copy(target: Path) -> Path:
    """Plain filesystem copy, used only when SQLite backup is unavailable."""
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(config.DB_PATH, target)
    return target
