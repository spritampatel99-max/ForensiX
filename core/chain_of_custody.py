"""Chain-of-custody queries and exports (event writing lives in audit_logger)."""

from __future__ import annotations

import csv
import io
import json
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit_logger import verify_custody_chain
from core.timeutil import format_in_timezone, iso_utc, utcnow
from database.models import CustodyEvent, Evidence


def list_custody_events(
    session: Session,
    *,
    case_id: str | None = None,
    evidence_id: str | None = None,
    event_type: str | None = None,
    newest_first: bool = False,
    include_demo: bool = True,
    limit: int = 5000,
) -> list[CustodyEvent]:
    query = select(CustodyEvent)
    if case_id:
        query = query.where(CustodyEvent.case_id == case_id)
    if evidence_id:
        query = query.where(CustodyEvent.evidence_id == evidence_id)
    if event_type:
        query = query.where(CustodyEvent.event_type == event_type)
    if not include_demo:
        query = query.where(CustodyEvent.is_demo.is_(False))
    order = CustodyEvent.id.desc() if newest_first else CustodyEvent.id.asc()
    return list(session.scalars(query.order_by(order).limit(limit)))


def custody_event_types(session: Session, case_id: str) -> list[str]:
    rows = session.execute(
        select(CustodyEvent.event_type).where(CustodyEvent.case_id == case_id).distinct()
    ).all()
    return sorted({row[0] for row in rows if row[0]})


def verify_case_chain(session: Session, case_id: str):
    return verify_custody_chain(session, case_id=case_id)


def export_custody_csv(events: Iterable[CustodyEvent]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "event_id", "occurred_at_utc", "event_type", "description", "operator",
            "evidence_id", "case_id", "source", "destination", "hash_algorithm",
            "hash_value", "previous_hash", "event_hash", "app_version", "notes",
        ]
    )
    for event in events:
        writer.writerow(
            [
                event.id,
                iso_utc(event.occurred_at),
                _safe(event.event_type),
                _safe(event.description),
                _safe(event.operator),
                event.evidence_id or "",
                event.case_id,
                _safe(event.source),
                _safe(event.destination),
                event.hash_algorithm,
                event.hash_value,
                event.previous_hash,
                event.event_hash,
                event.app_version,
                _safe(event.notes),
            ]
        )
    return buffer.getvalue()


def export_custody_json(session: Session, events: Iterable[CustodyEvent], case_id: str | None = None) -> str:
    verification = verify_custody_chain(session, case_id=case_id)
    payload = {
        "exported_at_utc": iso_utc(utcnow()),
        "chain_verification": verification.to_dict(),
        "limitation": (
            "A local hash-chained record can detect changes to stored events but cannot prevent an "
            "administrator from altering the database or application. It is not proof of legal admissibility."
        ),
        "events": [
            {
                "event_id": event.id,
                "occurred_at_utc": iso_utc(event.occurred_at),
                "event_type": event.event_type,
                "description": event.description,
                "operator": event.operator,
                "evidence_id": event.evidence_id,
                "case_id": event.case_id,
                "source": event.source,
                "destination": event.destination,
                "hash_algorithm": event.hash_algorithm,
                "hash_value": event.hash_value,
                "previous_hash": event.previous_hash,
                "event_hash": event.event_hash,
                "app_version": event.app_version,
                "notes": event.notes,
            }
            for event in events
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _safe(value: str) -> str:
    text = str(value or "")
    return "'" + text if text[:1] in {"=", "+", "-", "@"} else text
