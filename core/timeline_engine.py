"""Timeline event storage, filtering and export."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta
from typing import Any, Iterable

from sqlalchemy import Select, and_, or_, select
from sqlalchemy.orm import Session

from core.timeutil import format_in_timezone, iso_utc, parse_timestamp, utcnow
from database.models import Evidence, TimelineEvent


def add_event(
    session: Session,
    *,
    case_id: str,
    description: str,
    original_timestamp: str,
    timestamp_source: str,
    extraction_method: str,
    evidence_id: str | None = None,
    category: str = "Metadata",
    confidence: str = "Medium",
    analyst_notes: str = "",
    is_demo: bool = False,
    normalized_utc: datetime | None = None,
    quality: str | None = None,
) -> TimelineEvent | None:
    """Add a timeline event. Invalid timestamps are rejected, never invented."""
    parsed = normalized_utc
    if parsed is None:
        parsed, parsed_quality = parse_timestamp(original_timestamp)
        quality = quality or parsed_quality
        if parsed is None:
            return None
    else:
        quality = quality or "aware"
    event = TimelineEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        description=description,
        original_timestamp=str(original_timestamp)[:128],
        normalized_utc=parsed,
        timestamp_quality=quality or "naive",
        timestamp_source=timestamp_source,
        extraction_method=extraction_method,
        category=category,
        confidence=confidence,
        analyst_notes=analyst_notes,
        is_demo=is_demo,
    )
    session.add(event)
    return event


def delete_generated_events_for_evidence(session: Session, evidence_id: str) -> int:
    """Remove machine-generated events before re-extraction.

    Analyst-authored events (source ``Analyst``) are preserved.
    """
    events = list(
        session.scalars(
            select(TimelineEvent).where(
                TimelineEvent.evidence_id == evidence_id,
                TimelineEvent.timestamp_source != "Analyst",
            )
        )
    )
    for event in events:
        session.delete(event)
    return len(events)


def _filtered_query(
    *,
    case_id: str | None = None,
    evidence_id: str | None = None,
    category: str | None = None,
    search: str = "",
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    include_demo: bool = True,
) -> Select:
    query = select(TimelineEvent)
    if case_id:
        query = query.where(TimelineEvent.case_id == case_id)
    if evidence_id:
        query = query.where(TimelineEvent.evidence_id == evidence_id)
    if category:
        query = query.where(TimelineEvent.category == category)
    if search:
        pattern = "%" + search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(
            or_(
                TimelineEvent.description.ilike(pattern, escape="\\"),
                TimelineEvent.original_timestamp.ilike(pattern, escape="\\"),
                TimelineEvent.timestamp_source.ilike(pattern, escape="\\"),
                TimelineEvent.analyst_notes.ilike(pattern, escape="\\"),
            )
        )
    if date_from:
        query = query.where(TimelineEvent.normalized_utc >= date_from)
    if date_to:
        query = query.where(TimelineEvent.normalized_utc <= date_to)
    if not include_demo:
        query = query.where(TimelineEvent.is_demo.is_(False))
    return query


def list_events(
    session: Session,
    *,
    case_id: str | None = None,
    evidence_id: str | None = None,
    category: str | None = None,
    search: str = "",
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    newest_first: bool = False,
    include_demo: bool = True,
    limit: int = 5000,
) -> list[TimelineEvent]:
    query = _filtered_query(
        case_id=case_id,
        evidence_id=evidence_id,
        category=category,
        search=search,
        date_from=date_from,
        date_to=date_to,
        include_demo=include_demo,
    )
    order = TimelineEvent.normalized_utc.desc() if newest_first else TimelineEvent.normalized_utc.asc()
    return list(session.scalars(query.order_by(order).limit(limit)))


def timeline_categories(session: Session, case_id: str) -> list[str]:
    rows = session.execute(
        select(TimelineEvent.category).where(TimelineEvent.case_id == case_id).distinct()
    ).all()
    return sorted({row[0] for row in rows if row[0]})


def events_to_rows(events: Iterable[TimelineEvent], timezone_name: str = "UTC") -> list[dict[str, Any]]:
    rows = []
    for event in events:
        rows.append(
            {
                "event_id": event.id,
                "timestamp_utc": iso_utc(event.normalized_utc),
                "display_time": format_in_timezone(event.normalized_utc, timezone_name),
                "original_timestamp": event.original_timestamp,
                "timestamp_quality": event.timestamp_quality,
                "category": event.category,
                "description": event.description,
                "source": event.timestamp_source,
                "extraction_method": event.extraction_method,
                "confidence": event.confidence,
                "evidence_id": event.evidence_id or "",
                "analyst_notes": event.analyst_notes,
            }
        )
    return rows


def export_csv(events: Iterable[TimelineEvent], case_number: str = "") -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(
        [
            "event_id", "timestamp_utc", "original_timestamp", "timestamp_quality",
            "category", "description", "source", "extraction_method", "confidence",
            "evidence_id", "analyst_notes",
        ]
    )
    for event in events:
        writer.writerow(
            [
                event.id,
                iso_utc(event.normalized_utc) or "",
                _csv_safe(event.original_timestamp),
                event.timestamp_quality,
                _csv_safe(event.category),
                _csv_safe(event.description),
                _csv_safe(event.timestamp_source),
                _csv_safe(event.extraction_method),
                event.confidence,
                event.evidence_id or "",
                _csv_safe(event.analyst_notes),
            ]
        )
    return buffer.getvalue()


def export_json(events: Iterable[TimelineEvent], timezone_name: str = "UTC") -> str:
    return json.dumps(
        {
            "exported_at_utc": iso_utc(utcnow()),
            "display_timezone": timezone_name,
            "events": events_to_rows(events, timezone_name),
        },
        indent=2,
        ensure_ascii=False,
    )


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection in exported CSV cells."""
    text = str(value or "")
    if text[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def group_by_day(events: Iterable[TimelineEvent]) -> dict[str, list[TimelineEvent]]:
    grouped: dict[str, list[TimelineEvent]] = {}
    for event in events:
        key = event.normalized_utc.strftime("%Y-%m-%d") if event.normalized_utc else "Unknown date"
        grouped.setdefault(key, []).append(event)
    return dict(sorted(grouped.items(), reverse=True))
