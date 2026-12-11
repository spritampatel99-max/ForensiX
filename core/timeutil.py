"""Timezone-aware helpers used across ForensiX.

Database datetimes are stored as **naive UTC** (SQLite has no native timezone
type).  Every value that enters the database goes through :func:`to_utc_naive`
and every value shown to an analyst is converted explicitly with
:func:`format_in_timezone`.  Original timestamp strings are preserved next to
the normalised value so uncertainty is never hidden.
"""

from __future__ import annotations

from datetime import datetime, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from config import TIMESTAMP_FORMATS

UTC = timezone.utc


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (for SQLite storage)."""
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


def to_utc_naive(value: datetime) -> datetime:
    """Convert an aware datetime to naive UTC; naive values are assumed UTC."""
    if value.tzinfo is None:
        return value.replace(microsecond=0)
    return value.astimezone(UTC).replace(tzinfo=None, microsecond=0)


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    return to_utc_naive(value).replace(tzinfo=UTC).isoformat()


def parse_timestamp(value: object) -> tuple[datetime | None, str]:
    """Parse a timestamp string.

    Returns ``(normalised_naive_utc, quality)`` where quality is one of
    ``aware`` (timezone present), ``naive`` (no timezone supplied),
    ``date-only`` or ``invalid``.  The caller decides how to present
    uncertainty – we never invent a timezone.
    """
    if value is None:
        return None, "missing"
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return to_utc_naive(value), "aware"
        return value.replace(microsecond=0), "naive"

    text = str(value).strip()
    if not text:
        return None, "missing"

    # Normalise a trailing "Z" to a numeric offset python understands.
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    # ISO-8601 with offset (also handles "2024-01-01T10:00:00.123+02:00")
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is not None:
            return to_utc_naive(parsed), "aware"
        quality = "date-only" if len(text) <= 10 else "naive"
        return parsed.replace(microsecond=0), quality
    except ValueError:
        pass

    for fmt in TIMESTAMP_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        has_tz = "%z" in fmt
        if has_tz:
            return to_utc_naive(parsed), "aware"
        quality = "date-only" if fmt == "%Y-%m-%d" else "naive"
        return parsed.replace(microsecond=0), quality

    return None, "invalid"


def resolve_timezone(name: str | None) -> tzinfo:
    """Return a safe timezone object; falls back to UTC with a clear name."""
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def format_in_timezone(value: datetime | None, tz_name: str | None) -> str:
    if value is None:
        return "—"
    aware = value.replace(tzinfo=UTC)
    local = aware.astimezone(resolve_timezone(tz_name))
    return local.strftime("%Y-%m-%d %H:%M:%S %Z")


def human_size(num_bytes: int | float | None) -> str:
    if num_bytes is None:
        return "—"
    size = float(num_bytes)
    if size < 0:
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} TiB"


def duration_ms(started: datetime, finished: datetime) -> int:
    return max(0, int((finished - started).total_seconds() * 1000))
