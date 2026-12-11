"""Browser artefact identification for SQLite-based browser databases.

Supports common Chromium (History, Cookies, Web Data, Bookmarks) and Firefox
(places.sqlite, cookies.sqlite) table layouts.  This module only recognises and
counts tables – timestamps displayed by the UI are documented as needing
browser-specific epoch conversion before they can be trusted.
"""

from __future__ import annotations

from pathlib import Path

from analyzers.base import AnalysisOutput
from analyzers.sqlite_analyzer import _is_sqlite_file, open_readonly, quote_identifier

KNOWN_TABLES = {
    "urls": ("Chromium history URLs", "History"),
    "visits": ("Chromium visit records", "History"),
    "downloads": ("Chromium download records", "Downloads"),
    "downloads_url_chains": ("Chromium download URL chains", "Downloads"),
    "cookies": ("Cookie records", "Cookies"),
    "moz_places": ("Firefox places/history", "History"),
    "moz_historyvisits": ("Firefox visit records", "History"),
    "moz_cookies": ("Firefox cookies", "Cookies"),
    "moz_bookmarks": ("Firefox bookmarks", "Bookmarks"),
    "moz_annos": ("Firefox annotations", "History"),
    "autofill": ("Chromium autofill entries", "Autofill"),
    "keywords": ("Search engine keywords", "Search"),
    "logins": ("Saved login metadata", "Credentials"),
    "bookmarks": ("Bookmark entries", "Bookmarks"),
}

CHROMIUM_TIME_HINT = "Chromium timestamps often use microseconds since 1601-01-01 UTC; Firefox uses microseconds since 1970."


def analyze_browser_artifacts(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="browser_artifact_analyzer", category="browser")
    file_path = Path(path)
    if not _is_sqlite_file(file_path):
        output.fail("Not a SQLite database; browser artefact analysis skipped.")
        return output

    recognised: dict[str, list[str]] = {}
    try:
        with open_readonly(file_path) as connection:
            rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            tables = {row[0] for row in rows}
            for table, (label, group) in KNOWN_TABLES.items():
                if table in tables:
                    try:
                        count = connection.execute(
                            f"SELECT COUNT(*) FROM {quote_identifier(table)}"
                        ).fetchone()[0]
                    except Exception:
                        count = "unavailable"
                    recognised.setdefault(group, []).append(table)
                    output.add(f"{label} ({table})", f"{count} records", source="browser table heuristic")

            if not recognised:
                output.notes.append("No known Chromium or Firefox artefact tables were found in this database.")
                return output

            output.add("Artefact groups", ", ".join(sorted(recognised)), source="table-name heuristic")
            for table in sorted(tables & set(KNOWN_TABLES)):
                columns = connection.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()
                names = [column[1] for column in columns]
                if "url" in names and table in {"urls", "moz_places"}:
                    try:
                        sample = connection.execute(
                            f"SELECT url FROM {quote_identifier(table)} "
                            "WHERE url IS NOT NULL AND url != '' LIMIT 5"
                        ).fetchall()
                        for index, row in enumerate(sample, start=1):
                            url = str(row[0])
                            output.add(f"Sample URL {index} ({table})", url[:500], source="read-only SELECT")
                    except Exception:
                        pass
            output.notes.append(CHROMIUM_TIME_HINT)
            output.warn(
                "Browser databases may contain personal data. Only analyse artefacts you are authorised to examine."
            )
            output.notes.append("Cookies and logins are listed as counts only; no credential values are displayed.")
    except Exception as exc:
        output.fail(f"Browser artefact inspection failed: {exc}")
    return output
