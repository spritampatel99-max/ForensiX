"""Evidence integrity verification.

A re-verification re-hashes the stored vault copy and compares it with the
SHA-256 recorded at import.  The result, duration and any failure are written to
the evidence history and custody chain.  Verification never reads the original
source file automatically (the analyst may still have it, but the vault copy is
what is checked).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.audit_logger import append_audit_event, append_custody_event
from core.hash_engine import hash_file
from core.timeutil import utcnow
from database.models import Evidence, EvidenceHash


@dataclass
class VerificationResult:
    evidence_id: str
    evidence_number: str
    filename: str
    status: str
    expected: str
    actual: str = ""
    duration_ms: int = 0
    error: str = ""
    checked_at: datetime = field(default_factory=utcnow)

    @property
    def ok(self) -> bool:
        return self.status == "Verified"


class VerificationError(ValueError):
    pass


def verify_evidence(
    session: Session,
    evidence_id: str,
    *,
    operator: str = "operator",
    cancel_cb: Callable[[], bool] | None = None,
) -> VerificationResult:
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise VerificationError("Evidence record not found.")

    expected = (evidence.sha256 or "").lower()
    outcome = hash_file(evidence.stored_path, ("sha256",), cancel_cb=cancel_cb)

    result = VerificationResult(
        evidence_id=evidence.id,
        evidence_number=evidence.evidence_number,
        filename=evidence.original_filename,
        status="Unverified",
        expected=expected,
        actual=outcome.digest("sha256") or "",
        duration_ms=outcome.duration_ms,
        error=outcome.error,
    )

    if outcome.status == "missing":
        result.status = "Failed"
        result.error = "Stored evidence copy is missing from the vault."
    elif outcome.status == "inaccessible":
        result.status = "Failed"
        result.error = outcome.error
    elif outcome.status == "cancelled":
        result.status = "Unverified"
        result.error = "Verification cancelled by the operator."
        return result
    elif outcome.status == "changed":
        result.status = "Mismatch"
        result.error = "The stored copy changed while it was being read."
    elif outcome.status != "ok":
        result.status = "Failed"
        result.error = outcome.error or "Hashing failed."
    elif outcome.digest("sha256") != expected:
        result.status = "Mismatch"
        result.error = "The stored copy SHA-256 does not match the recorded digest."
    else:
        result.status = "Verified"

    evidence.verification_status = result.status
    evidence.updated_at = utcnow()
    session.add(
        EvidenceHash(
            evidence_id=evidence.id,
            algorithm="sha256",
            digest=result.actual or "unavailable",
            source="reverify",
            computed_at=result.checked_at,
            duration_ms=result.duration_ms,
            notes=result.error,
        )
    )

    if result.status == "Verified":
        append_custody_event(
            session,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            event_type="Hash verified",
            description=f"Integrity re-verification succeeded for {evidence.evidence_number}.",
            operator=operator,
            hash_algorithm="sha256",
            hash_value=result.actual,
            is_demo=evidence.is_demo,
        )
    else:
        append_custody_event(
            session,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            event_type="Integrity verification failed",
            description=(
                f"Integrity re-verification for {evidence.evidence_number} returned {result.status}. "
                f"{result.error}"
            ),
            operator=operator,
            hash_algorithm="sha256",
            hash_value=result.actual,
            notes=result.error,
            is_demo=evidence.is_demo,
        )

    append_audit_event(
        session,
        event_type="integrity_checked",
        actor=operator,
        case_id=evidence.case_id,
        description=(
            f"{evidence.evidence_number} integrity check: {result.status} "
            f"({result.duration_ms} ms)."
        ),
        payload={
            "evidence_id": evidence.id,
            "status": result.status,
            "expected": expected,
            "actual": result.actual,
            "error": result.error,
        },
        is_demo=evidence.is_demo,
    )
    session.flush()
    return result


def verify_case(
    session: Session,
    case_id: str,
    *,
    operator: str = "operator",
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> list[VerificationResult]:
    items = list(
        session.scalars(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.evidence_number))
    )
    results = []
    for index, item in enumerate(items, start=1):
        if progress_cb:
            progress_cb(index, len(items), item.evidence_number)
        results.append(verify_evidence(session, item.id, operator=operator))
    return results


def verification_summary(session: Session, case_id: str | None = None) -> dict[str, int]:
    query = select(Evidence.verification_status)
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    counts: dict[str, int] = {}
    for status in session.scalars(query):
        counts[status] = counts.get(status, 0) + 1
    return counts
