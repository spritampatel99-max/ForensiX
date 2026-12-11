"""Hash-chained audit and chain-of-custody recording.

Each event stores the SHA-256 of a canonical JSON serialisation of its own
fields **plus** the previous event's hash.  Altering or removing an event
therefore breaks verification of every later event.

Limitation (also stated in the UI and SECURITY.md): a local SQLite database is
not tamper-proof.  This detects accidental or casual modification, it does not
make the record immutable and it is not a legal guarantee.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

import config
from core.timeutil import iso_utc, utcnow
from database.models import AuditEvent, CustodyEvent

_chain_lock = threading.Lock()


def canonical_json(payload: dict[str, Any]) -> str:
    """Deterministic JSON: sorted keys, no spaces, UTF-8 preserved."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _audit_payload(row: AuditEvent) -> dict[str, Any]:
    return {
        "id": row.id,
        "case_id": row.case_id,
        "event_type": row.event_type,
        "actor": row.actor or "",
        "description": row.description or "",
        "payload_json": row.payload_json or "{}",
        "created_at": iso_utc(row.created_at),
        "previous_hash": row.previous_hash or "",
    }


def _custody_payload(row: CustodyEvent) -> dict[str, Any]:
    return {
        "id": row.id,
        "case_id": row.case_id,
        "evidence_id": row.evidence_id,
        "event_type": row.event_type,
        "description": row.description or "",
        "operator": row.operator or "",
        "occurred_at": iso_utc(row.occurred_at),
        "source": row.source or "",
        "destination": row.destination or "",
        "hash_algorithm": row.hash_algorithm or "",
        "hash_value": row.hash_value or "",
        "notes": row.notes or "",
        "app_version": row.app_version or "",
        "previous_hash": row.previous_hash or "",
    }


def append_audit_event(
    session: Session,
    *,
    event_type: str,
    actor: str = "",
    description: str = "",
    case_id: str | None = None,
    payload: dict[str, Any] | None = None,
    is_demo: bool = False,
) -> AuditEvent:
    """Append one audit event and commit it immediately inside the caller's session.

    The caller controls the transaction; this function only flushes so the
    autoincrement id is available for the canonical hash.
    """
    with _chain_lock:
        last = session.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1)).first()
        row = AuditEvent(
            case_id=case_id,
            event_type=event_type,
            actor=actor or "",
            description=description or "",
            payload_json=canonical_json(payload or {}),
            created_at=utcnow(),
            previous_hash=last.event_hash if last else "",
            is_demo=is_demo,
        )
        session.add(row)
        session.flush()
        row.event_hash = sha256_hex(canonical_json(_audit_payload(row)))
        session.flush()
    return row


def append_custody_event(
    session: Session,
    *,
    case_id: str,
    event_type: str,
    description: str = "",
    operator: str = "",
    evidence_id: str | None = None,
    source: str = "",
    destination: str = "",
    hash_algorithm: str = "",
    hash_value: str = "",
    notes: str = "",
    occurred_at=None,
    is_demo: bool = False,
) -> CustodyEvent:
    with _chain_lock:
        last = session.scalars(select(CustodyEvent).order_by(CustodyEvent.id.desc()).limit(1)).first()
        row = CustodyEvent(
            case_id=case_id,
            evidence_id=evidence_id,
            event_type=event_type,
            description=description or "",
            operator=operator or "",
            occurred_at=occurred_at or utcnow(),
            source=source or "",
            destination=destination or "",
            hash_algorithm=hash_algorithm or "",
            hash_value=hash_value or "",
            notes=notes or "",
            app_version=config.VERSION,
            previous_hash=last.event_hash if last else "",
            is_demo=is_demo,
        )
        session.add(row)
        session.flush()
        row.event_hash = sha256_hex(canonical_json(_custody_payload(row)))
        session.flush()
    return row


@dataclass
class ChainVerification:
    valid: bool = True
    total: int = 0
    checked: int = 0
    errors: list[str] = field(default_factory=list)
    details: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "total": self.total,
            "checked": self.checked,
            "errors": self.errors,
        }


def verify_audit_chain(session: Session, limit: int | None = None) -> ChainVerification:
    query = select(AuditEvent).order_by(AuditEvent.id.asc())
    if limit:
        query = query.limit(limit)
    rows = list(session.scalars(query))
    result = ChainVerification(total=len(rows))
    previous_hash = ""
    for index, row in enumerate(rows):
        expected = sha256_hex(canonical_json(_audit_payload(row)))
        if row.previous_hash != previous_hash:
            result.errors.append(
                f"Audit event #{row.id}: previous-hash link does not match the preceding event."
            )
        if row.event_hash != expected:
            result.errors.append(f"Audit event #{row.id}: stored hash does not match its content.")
        result.details.append(
            {
                "id": row.id,
                "event_type": row.event_type,
                "valid": row.event_hash == expected and row.previous_hash == previous_hash,
            }
        )
        previous_hash = row.event_hash
        result.checked += 1
    result.valid = not result.errors
    return result


def verify_custody_chain(session: Session, case_id: str | None = None) -> ChainVerification:
    query = select(CustodyEvent).order_by(CustodyEvent.id.asc())
    if case_id:
        query = query.where(CustodyEvent.case_id == case_id)
    rows = list(session.scalars(query))
    result = ChainVerification(total=len(rows))

    if case_id:
        # A case-scoped chain starts at the first event for that case; the
        # stored previous_hash still points at the global predecessor, so we
        # verify the case's own links only when they are internally consistent.
        previous_hash = rows[0].previous_hash if rows else ""
    else:
        previous_hash = ""

    for row in rows:
        expected = sha256_hex(canonical_json(_custody_payload(row)))
        if row.previous_hash != previous_hash:
            result.errors.append(
                f"Custody event #{row.id}: previous-hash link does not match the preceding event."
            )
        if row.event_hash != expected:
            result.errors.append(f"Custody event #{row.id}: stored hash does not match its content.")
        result.details.append(
            {
                "id": row.id,
                "event_type": row.event_type,
                "valid": row.event_hash == expected and row.previous_hash == previous_hash,
            }
        )
        previous_hash = row.event_hash
        result.checked += 1
    result.valid = not result.errors
    return result


def imprint_custody_chain(session: Session) -> str:
    """Return the latest custody hash – useful as a point-in-time imprint."""
    last = session.scalars(select(CustodyEvent).order_by(CustodyEvent.id.desc()).limit(1)).first()
    return last.event_hash if last else ""
