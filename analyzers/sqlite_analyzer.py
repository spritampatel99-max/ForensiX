"""Read-only SQLite examination.

Safety measures:

* the database is opened with ``mode=ro`` (and ``query_only`` as a second bar);
* only introspection queries and ``COUNT(*)`` / small ``SELECT *`` previews run;
* table names are validated against ``sqlite_master`` before being quoted;
* no arbitrary user SQL is executed anywhere in the application.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from urllib.parse import quote

import config
from analyzers.base import AnalysisOutput

TIMESTAMP_COLUMN_HINTS = ("date", "time", "created", "modified", "updated", "timestamp", "visit", "expiry")
MAX_TABLES = 200
SAMPLE_ROWS = 5


def _is_sqlite_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def open_readonly(path: str | Path) -> sqlite3.Connection:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("Database file not found.")
    uri = f"file:{quote(file_path.as_posix(), safe='/:')}?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def quote_identifier(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def list_tables(path: str | Path) -> list[str]:
    with open_readonly(path) as connection:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return [row[0] for row in rows]


def table_preview(path: str | Path, table: str, limit: int = config.MAX_TABLE_PREVIEW_ROWS) -> dict[str, object]:
    """Preview rows of a validated table. Never accepts arbitrary SQL."""
    allowed = set(list_tables(path))
    if table not in allowed:
        raise ValueError("Table name is not present in this database.")
    limit = max(1, min(int(limit), config.MAX_TABLE_PREVIEW_ROWS))
    with open_readonly(path) as connection:
        cursor = connection.execute(f"SELECT * FROM {quote_identifier(table)} LIMIT ?", (limit,))
        columns = [column[0] for column in cursor.description or []]
        rows = []
        for row in cursor.fetchall():
            rendered = []
            for value in row:
                if isinstance(value, bytes):
                    rendered.append(f"<BLOB {len(value)} bytes: {value[:32].hex()}>")
                elif value is None:
                    rendered.append("NULL")
                else:
                    text = str(value)
                    rendered.append(text if len(text) <= 500 else text[:500] + "…")
            rows.append(rendered)
    return {"table": table, "columns": columns, "rows": rows, "limit": limit}


def analyze_sqlite(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="sqlite_analyzer", category="database")
    file_path = Path(path)
    if not _is_sqlite_file(file_path):
        output.fail("File does not begin with a SQLite 3 header. It may be encrypted, corrupted or a different format.")
        return output

    try:
        size = file_path.stat().st_size
        output.add("Database size", size, source="filesystem", value_type="integer")
        with open_readonly(file_path) as connection:
            output.add("SQLite version", sqlite3.sqlite_version, source="sqlite3 library")
            try:
                page_size = connection.execute("PRAGMA page_size").fetchone()[0]
                page_count = connection.execute("PRAGMA page_count").fetchone()[0]
                encoding = connection.execute("PRAGMA encoding").fetchone()[0]
                journal = connection.execute("PRAGMA journal_mode").fetchone()[0]
                output.add("Page size", page_size, source="PRAGMA page_size", value_type="integer")
                output.add("Page count", page_count, source="PRAGMA page_count", value_type="integer")
                output.add("Text encoding", encoding, source="PRAGMA encoding")
                output.add("Journal mode", journal, source="PRAGMA journal_mode")
            except sqlite3.DatabaseError:
                pass

            tables = connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            output.add("Table count", len(tables), source="sqlite_master", value_type="integer")
            for table_index, table_row in enumerate(tables[:MAX_TABLES], start=1):
                table = table_row[0]
                schema = table_row[1] or ""
                columns = connection.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()
                column_names = [column[1] for column in columns]
                try:
                    row_count = connection.execute(
                        f"SELECT COUNT(*) FROM {quote_identifier(table)}"
                    ).fetchone()[0]
                except sqlite3.DatabaseError as exc:
                    row_count = f"unavailable ({exc})"
                output.tables.append(
                    {
                        "name": table,
                        "columns": column_names,
                        "count": row_count,
                        "schema": schema,
                    }
                )
                output.add(f"Table {table}", f"{row_count} rows · {len(column_names)} columns", source="sqlite_master")
                for column in columns:
                    output.add(
                        f"{table}.{column[1]}",
                        f"type={column[2] or 'unspecified'}, not_null={bool(column[3])}, primary_key={bool(column[5])}",
                        source="PRAGMA table_info",
                    )

                if table_index <= 25 and isinstance(row_count, int) and row_count > 0:
                    hints = [name for name in column_names if any(hint in name.lower() for hint in TIMESTAMP_COLUMN_HINTS)]
                    for hint in hints[:2]:
                        try:
                            sample = connection.execute(
                                f"SELECT {quote_identifier(hint)} FROM {quote_identifier(table)} "
                                f"WHERE {quote_identifier(hint)} IS NOT NULL LIMIT 3"
                            ).fetchall()
                        except sqlite3.DatabaseError:
                            continue
                        for row in sample:
                            output.add_timestamp(
                                f"{table}.{hint} value",
                                row[0],
                                source=f"SQLite table {table}",
                                method="Column-name heuristic; value type not verified",
                                category="Database",
                                confidence="Low",
                            )

            if len(tables) > MAX_TABLES:
                output.warn(f"Only the first {MAX_TABLES} tables were inspected.")
            output.notes.append(
                "The database was opened read-only. Timestamps found in columns with date-like names are "
                "low-confidence observations until their schema meaning is confirmed."
            )
    except sqlite3.DatabaseError as exc:
        output.fail(f"SQLite inspection failed: {exc}")
    except OSError as exc:
        output.fail(f"Database could not be read: {exc}")
    return output
