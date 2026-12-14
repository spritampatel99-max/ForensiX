"""Investigation notes with edit history.

Notes are analyst-authored and deliberately separated from automated
observations.  Every edit keeps a revision row so the original wording is not
lost.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from core.audit_logger import append_audit_event
from core.timeutil import utcnow
from database.models import InvestigationNote, NoteRevision

NOTE_CATEGORIES = [
    "Observation",
    "Technical Finding",
    "Hypothesis",
    "Analyst Comment",
    "Question",
    "Limitation",
    "Conclusion",
]


class NoteError(ValueError):
    pass


def create_note(
    session: Session,
    *,
    case_id: str,
    title: str,
    description: str = "",
    author: str = "",
    category: str = "Observation",
    tags: str = "",
    references: str = "",
    evidence_id: str | None = None,
    include_in_report: bool = True,
    is_demo: bool = False,
) -> InvestigationNote:
    if not title.strip():
        raise NoteError("A note title is required.")
    if category not in NOTE_CATEGORIES:
        raise NoteError("Unknown note category.")
    note = InvestigationNote(
        case_id=case_id,
        evidence_id=evidence_id,
        title=title.strip()[:255],
        description=description.strip(),
        author=author.strip()[:255],
        category=category,
        tags=tags.strip()[:512],
        references=references.strip(),
        include_in_report=include_in_report,
        is_demo=is_demo,
    )
    session.add(note)
    session.flush()
    append_audit_event(
        session,
        event_type="note_created",
        actor=author,
        case_id=case_id,
        description=f"Note created: {note.title}",
        payload={"note_id": note.id, "category": category, "evidence_id": evidence_id},
        is_demo=is_demo,
    )
    return note


def update_note(
    session: Session,
    note_id: str,
    *,
    data: dict[str, Any],
    editor: str = "",
) -> InvestigationNote:
    note = session.get(InvestigationNote, note_id)
    if note is None:
        raise NoteError("Note not found.")

    changes = {}
    for field in ("title", "description", "category", "tags", "references", "include_in_report"):
        if field not in data or data[field] is None:
            continue
        value = data[field]
        if field == "category" and value not in NOTE_CATEGORIES:
            raise NoteError("Unknown note category.")
        if field == "include_in_report":
            value = bool(value)
        if getattr(note, field) != value:
            changes[field] = value

    if not changes:
        return note

    session.add(
        NoteRevision(
            note_id=note.id,
            title=note.title,
            description=note.description,
            category=note.category,
            author=note.author,
            edited_at=utcnow(),
            edited_by=editor,
        )
    )
    for field, value in changes.items():
        setattr(note, field, value)
    note.updated_at = utcnow()
    append_audit_event(
        session,
        event_type="note_updated",
        actor=editor,
        case_id=note.case_id,
        description=f"Note updated: {note.title}",
        payload={"note_id": note.id, "changed_fields": sorted(changes)},
        is_demo=note.is_demo,
    )
    return note


def delete_note(session: Session, note_id: str, *, operator: str = "") -> None:
    note = session.get(InvestigationNote, note_id)
    if note is None:
        raise NoteError("Note not found.")
    append_audit_event(
        session,
        event_type="note_deleted",
        actor=operator,
        case_id=note.case_id,
        description=f"Note deleted: {note.title}",
        payload={"note_id": note.id, "category": note.category},
        is_demo=note.is_demo,
    )
    session.delete(note)


def list_notes(
    session: Session,
    *,
    case_id: str,
    category: str | None = None,
    search: str = "",
    include_in_report_only: bool = False,
    include_demo: bool = True,
) -> list[InvestigationNote]:
    query = select(InvestigationNote).where(InvestigationNote.case_id == case_id)
    if category:
        query = query.where(InvestigationNote.category == category)
    if search:
        pattern = "%" + search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(
            or_(
                InvestigationNote.title.ilike(pattern, escape="\\"),
                InvestigationNote.description.ilike(pattern, escape="\\"),
                InvestigationNote.tags.ilike(pattern, escape="\\"),
            )
        )
    if include_in_report_only:
        query = query.where(InvestigationNote.include_in_report.is_(True))
    if not include_demo:
        query = query.where(InvestigationNote.is_demo.is_(False))
    return list(session.scalars(query.order_by(InvestigationNote.created_at.desc())))


def revisions_for(session: Session, note_id: str) -> list[NoteRevision]:
    return list(
        session.scalars(
            select(NoteRevision).where(NoteRevision.note_id == note_id).order_by(NoteRevision.edited_at)
        )
    )
