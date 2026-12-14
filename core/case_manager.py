"""Investigation case lifecycle management."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

import config
from core.audit_logger import append_audit_event, append_custody_event
from core.timeutil import parse_timestamp, utcnow
from database.models import AuditEvent, Case, CustodyEvent, Evidence, GeneratedReport, InvestigationNote, TimelineEvent


class CaseError(ValueError):
    """Raised for invalid case operations with a user-facing message."""


def _clean(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def generate_case_number(session: Session) -> str:
    year = datetime.now().year
    prefix = f"FX-{year}-"
    existing = session.scalars(select(Case.case_number).where(Case.case_number.like(f"{prefix}%"))).all()
    used = set()
    for number in existing:
        try:
            used.add(int(number.rsplit("-", 1)[1]))
        except (IndexError, ValueError):
            continue
    candidate = 1
    while candidate in used:
        candidate += 1
    return f"{prefix}{candidate:04d}"


def validate_case_data(data: dict[str, Any], *, partial: bool = False) -> dict[str, str]:
    """Return field -> message for invalid input (empty dict means valid)."""
    errors: dict[str, str] = {}
    if not partial or "title" in data:
        if not _clean(data.get("title")):
            errors["title"] = "A case title is required."
        elif len(_clean(data.get("title"))) > 255:
            errors["title"] = "Title must be 255 characters or fewer."
    if "status" in data and data["status"] not in config.CASE_STATUSES:
        errors["status"] = f"Status must be one of: {', '.join(config.CASE_STATUSES)}."
    if "priority" in data and data["priority"] not in config.CASE_PRIORITIES:
        errors["priority"] = f"Priority must be one of: {', '.join(config.CASE_PRIORITIES)}."
    if data.get("investigation_start"):
        parsed, quality = parse_timestamp(data["investigation_start"])
        if parsed is None:
            errors["investigation_start"] = f"Could not parse start date ({quality})."
    return errors


def create_case(
    session: Session,
    *,
    title: str,
    description: str = "",
    investigator: str = "",
    organization: str = "",
    reference_number: str = "",
    priority: str = "Medium",
    status: str = "Open",
    tags: str = "",
    notes: str = "",
    investigation_start: str | datetime | None = None,
    case_number: str | None = None,
    is_demo: bool = False,
    operator: str = "",
) -> Case:
    payload = {
        "title": title,
        "description": description,
        "investigator": investigator,
        "organization": organization,
        "reference_number": reference_number,
        "priority": priority,
        "status": status,
        "tags": tags,
        "notes": notes,
        "investigation_start": investigation_start,
    }
    errors = validate_case_data(payload)
    if errors:
        raise CaseError("; ".join(errors.values()))

    number = _clean(case_number, 64) if case_number else generate_case_number(session)
    if session.scalar(select(Case).where(Case.case_number == number)):
        raise CaseError(f"Case number '{number}' already exists. Case numbers are never reused.")

    parsed_start = None
    if investigation_start:
        parsed_start, quality = parse_timestamp(investigation_start)
        if parsed_start is None:
            raise CaseError(f"Invalid investigation start date ({quality}).")

    case = Case(
        case_number=number,
        title=_clean(title, 255),
        description=_clean(description, 100_000),
        investigator=_clean(investigator, 255),
        organization=_clean(organization, 255),
        reference_number=_clean(reference_number, 128),
        investigation_start=parsed_start,
        priority=priority,
        status=status,
        tags=_clean(tags),
        notes=_clean(notes, 100_000),
        is_demo=is_demo,
    )
    session.add(case)
    session.flush()

    append_audit_event(
        session,
        event_type="case_created",
        actor=operator or investigator or "operator",
        case_id=case.id,
        description=f"Case {case.case_number} created: {case.title}",
        payload={"case_number": case.case_number, "is_demo": is_demo},
        is_demo=is_demo,
    )
    append_custody_event(
        session,
        case_id=case.id,
        event_type="Case opened",
        description=f"Investigation case {case.case_number} opened.",
        operator=operator or investigator or "operator",
        is_demo=is_demo,
    )
    return case


def update_case(session: Session, case_id: str, data: dict[str, Any], *, operator: str = "") -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseError("Case not found.")
    errors = validate_case_data(data, partial=True)
    if errors:
        raise CaseError("; ".join(errors.values()))

    changes: dict[str, Any] = {}
    simple_fields = (
        "title", "description", "investigator", "organization", "reference_number",
        "priority", "status", "tags", "notes", "case_number",
    )
    for field in simple_fields:
        if field not in data or data[field] is None:
            continue
        value = _clean(data[field], 100_000 if field in {"description", "notes"} else 512)
        if field == "title":
            value = value[:255]
        current = getattr(case, field)
        if value != current:
            setattr(case, field, value)
            changes[field] = value

    if "investigation_start" in data and data["investigation_start"] is not None:
        parsed, quality = parse_timestamp(data["investigation_start"])
        if parsed is None:
            raise CaseError(f"Invalid investigation start date ({quality}).")
        if parsed != case.investigation_start:
            case.investigation_start = parsed
            changes["investigation_start"] = parsed.isoformat()

    if changes:
        case.updated_at = utcnow()
        append_audit_event(
            session,
            event_type="case_updated",
            actor=operator,
            case_id=case.id,
            description=f"Case {case.case_number} updated.",
            payload={"changed_fields": sorted(changes.keys())},
            is_demo=case.is_demo,
        )
    return case


def set_case_status(session: Session, case_id: str, status: str, *, operator: str = "") -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseError("Case not found.")
    if status not in config.CASE_STATUSES:
        raise CaseError("Unknown case status.")
    previous = case.status
    case.status = status
    case.archived_at = utcnow() if status == "Archived" else None
    append_audit_event(
        session,
        event_type="case_status_changed",
        actor=operator,
        case_id=case.id,
        description=f"Case {case.case_number}: {previous} → {status}.",
        payload={"previous": previous, "new": status},
        is_demo=case.is_demo,
    )
    return case


def archive_case(session: Session, case_id: str, *, operator: str = "") -> Case:
    """Archive is soft: records and evidence are preserved, nothing deleted."""
    return set_case_status(session, case_id, "Archived", operator=operator)


def get_case(session: Session, case_id: str) -> Case | None:
    return session.get(Case, case_id)


def get_case_by_number(session: Session, number: str) -> Case | None:
    return session.scalar(select(Case).where(Case.case_number == number))


def list_cases(
    session: Session,
    *,
    search: str = "",
    status: str | None = None,
    priority: str | None = None,
    include_archived: bool = True,
    include_demo: bool = True,
    limit: int = 500,
) -> list[Case]:
    query = select(Case)
    if search:
        pattern = "%" + search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(
            or_(
                Case.case_number.ilike(pattern, escape="\\"),
                Case.title.ilike(pattern, escape="\\"),
                Case.description.ilike(pattern, escape="\\"),
                Case.investigator.ilike(pattern, escape="\\"),
                Case.tags.ilike(pattern, escape="\\"),
            )
        )
    if status:
        query = query.where(Case.status == status)
    elif not include_archived:
        query = query.where(Case.status != "Archived")
    if priority:
        query = query.where(Case.priority == priority)
    if not include_demo:
        query = query.where(Case.is_demo.is_(False))
    return list(session.scalars(query.order_by(Case.created_at.desc()).limit(limit)))


def case_counts(session: Session, include_demo: bool = True) -> dict[str, Any]:
    def base():
        query = select(func.count(Case.id))
        if not include_demo:
            query = query.where(Case.is_demo.is_(False))
        return query

    total = session.scalar(base()) or 0
    by_status = {
        status: session.scalar(base().where(Case.status == status)) or 0
        for status in config.CASE_STATUSES
    }
    # "Active" means anything not completed or archived.
    active = total - by_status.get("Completed", 0) - by_status.get("Archived", 0)
    return {"total": total, "active": active, "closed": by_status.get("Completed", 0), "by_status": by_status}


def case_summary(session: Session, case_id: str) -> dict[str, Any]:
    evidence_count = session.scalar(select(func.count(Evidence.id)).where(Evidence.case_id == case_id)) or 0
    evidence_size = session.scalar(select(func.sum(Evidence.size_bytes)).where(Evidence.case_id == case_id)) or 0
    verified = session.scalar(
        select(func.count(Evidence.id)).where(Evidence.case_id == case_id, Evidence.verification_status == "Verified")
    ) or 0
    mismatched = session.scalar(
        select(func.count(Evidence.id)).where(Evidence.case_id == case_id, Evidence.verification_status == "Mismatch")
    ) or 0
    timeline_count = session.scalar(select(func.count(TimelineEvent.id)).where(TimelineEvent.case_id == case_id)) or 0
    notes_count = session.scalar(select(func.count(InvestigationNote.id)).where(InvestigationNote.case_id == case_id)) or 0
    reports_count = session.scalar(select(func.count(GeneratedReport.id)).where(GeneratedReport.case_id == case_id)) or 0
    custody_count = session.scalar(select(func.count(CustodyEvent.id)).where(CustodyEvent.case_id == case_id)) or 0
    return {
        "evidence_count": evidence_count,
        "evidence_size": evidence_size,
        "verified": verified,
        "mismatched": mismatched,
        "timeline_count": timeline_count,
        "notes_count": notes_count,
        "reports_count": reports_count,
        "custody_count": custody_count,
    }


def case_activity(session: Session, case_id: str, limit: int = 25) -> list[AuditEvent]:
    return list(
        session.scalars(
            select(AuditEvent)
            .where(AuditEvent.case_id == case_id)
            .order_by(AuditEvent.created_at.desc())
            .limit(limit)
        )
    )


def export_case_dict(session: Session, case_id: str) -> dict[str, Any]:
    case = session.get(Case, case_id)
    if case is None:
        raise CaseError("Case not found.")
    evidence = list(session.scalars(select(Evidence).where(Evidence.case_id == case_id)))
    return {
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "investigator": case.investigator,
        "organization": case.organization,
        "reference_number": case.reference_number,
        "status": case.status,
        "priority": case.priority,
        "tags": case.tags,
        "notes": case.notes,
        "created_at": case.created_at.isoformat() if case.created_at else None,
        "investigation_start": case.investigation_start.isoformat() if case.investigation_start else None,
        "is_demo": case.is_demo,
        "summary": case_summary(session, case_id),
        "evidence": [
            {
                "evidence_number": item.evidence_number,
                "original_filename": item.original_filename,
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
                "verification_status": item.verification_status,
                "imported_at": item.imported_at.isoformat() if item.imported_at else None,
            }
            for item in evidence
        ],
    }


def delete_case(
    session: Session,
    case_id: str,
    *,
    confirm_case_number: str,
    delete_evidence_files: bool = False,
    operator: str = "",
) -> None:
    """Permanently remove a case only after explicit confirmation.

    Evidence files are *never* deleted unless ``delete_evidence_files`` is
    requested and the case number matches exactly.  The caller (UI) must present
    a second confirmation for file deletion.
    """
    case = session.get(Case, case_id)
    if case is None:
        raise CaseError("Case not found.")
    if confirm_case_number.strip() != case.case_number:
        raise CaseError("Confirmation text does not match the case number. Nothing was deleted.")
    if case.evidence and not delete_evidence_files:
        raise CaseError(
            "This case still has evidence records. Archive the case instead, or explicitly "
            "choose to delete stored evidence copies after reviewing what that means."
        )

    from pathlib import Path

    stored_paths = [Path(item.stored_path) for item in case.evidence if item.stored_path]
    append_audit_event(
        session,
        event_type="case_deleted",
        actor=operator,
        description=f"Case {case.case_number} permanently deleted (explicit confirmation).",
        payload={"delete_evidence_files": delete_evidence_files},
        is_demo=case.is_demo,
    )
    # Database cascades remove case-scoped rows; custody/audit context remains
    # only where explicitly not linked to the case.
    session.delete(case)
    session.flush()

    if delete_evidence_files:
        for path in stored_paths:
            try:
                if path.is_file():
                    path.unlink()
            except OSError:
                # Filesystem cleanup failures are reported by the UI layer via logs.
                pass


def stats_totals(session: Session, include_demo: bool = True) -> dict[str, Any]:
    def ecount(*conditions):
        query = select(func.count(Evidence.id))
        if not include_demo:
            query = query.where(Evidence.is_demo.is_(False))
        for condition in conditions:
            query = query.where(condition)
        return session.scalar(query) or 0

    return {
        "cases": case_counts(session, include_demo),
        "evidence_total": ecount(),
        "evidence_size": session.scalar(
            select(func.sum(Evidence.size_bytes)).where(
                *( [] if include_demo else [Evidence.is_demo.is_(False)] )
            )
        ) or 0,
        "verified": ecount(Evidence.verification_status == "Verified"),
        "mismatched": ecount(Evidence.verification_status == "Mismatch"),
        "unverified": ecount(Evidence.verification_status.in_(["Unverified", "Pending"])),
    }
