"""Global investigation search across cases, evidence, metadata and notes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from database.models import Case, Evidence, InvestigationNote, MetadataRecord, TimelineEvent


@dataclass
class SearchHit:
    category: str
    identifier: str
    title: str
    subtitle: str = ""
    case_id: str = ""
    evidence_id: str = ""
    detail: str = ""


@dataclass
class SearchResults:
    query: str
    hits: list[SearchHit] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return len(self.hits)


def search_all(
    session: Session,
    query: str,
    *,
    case_id: str | None = None,
    include_demo: bool = True,
    limit_per_category: int = 50,
) -> SearchResults:
    text = (query or "").strip()
    results = SearchResults(query=text)
    if len(text) < 2:
        return results
    pattern = f"%{text}%"

    case_query = select(Case).where(
        or_(
            Case.case_number.ilike(pattern),
            Case.title.ilike(pattern),
            Case.description.ilike(pattern),
            Case.investigator.ilike(pattern),
            Case.tags.ilike(pattern),
            Case.reference_number.ilike(pattern),
        )
    )
    if case_id:
        case_query = case_query.where(Case.id == case_id)
    if not include_demo:
        case_query = case_query.where(Case.is_demo.is_(False))
    for case in session.scalars(case_query.limit(limit_per_category)):
        results.hits.append(
            SearchHit(
                category="Case",
                identifier=case.case_number,
                title=case.title,
                subtitle=f"{case.status} · {case.priority}",
                case_id=case.id,
                detail=case.description[:240],
            )
        )

    evidence_query = select(Evidence).where(
        or_(
            Evidence.original_filename.ilike(pattern),
            Evidence.evidence_number.ilike(pattern),
            Evidence.sha256.ilike(pattern),
            Evidence.sha512.ilike(pattern),
            Evidence.source_path.ilike(pattern),
            Evidence.detected_format.ilike(pattern),
            Evidence.tags.ilike(pattern),
            Evidence.description.ilike(pattern),
            Evidence.mime_type.ilike(pattern),
        )
    )
    if case_id:
        evidence_query = evidence_query.where(Evidence.case_id == case_id)
    if not include_demo:
        evidence_query = evidence_query.where(Evidence.is_demo.is_(False))
    for evidence in session.scalars(evidence_query.limit(limit_per_category)):
        results.hits.append(
            SearchHit(
                category="Evidence",
                identifier=evidence.evidence_number,
                title=evidence.original_filename,
                subtitle=f"{evidence.detected_format} · {evidence.size_bytes} bytes · {evidence.verification_status}",
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                detail=evidence.sha256,
            )
        )

    metadata_query = (
        select(MetadataRecord, Evidence)
        .join(Evidence, MetadataRecord.evidence_id == Evidence.id)
        .where(or_(MetadataRecord.key.ilike(pattern), MetadataRecord.value.ilike(pattern)))
    )
    if case_id:
        metadata_query = metadata_query.where(Evidence.case_id == case_id)
    if not include_demo:
        metadata_query = metadata_query.where(Evidence.is_demo.is_(False))
    for record, evidence in session.execute(metadata_query.limit(limit_per_category)).all():
        results.hits.append(
            SearchHit(
                category="Metadata",
                identifier=record.key,
                title=record.value[:200],
                subtitle=f"on {evidence.evidence_number} · {record.category}",
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                detail=record.source,
            )
        )

    notes_query = select(InvestigationNote).where(
        or_(
            InvestigationNote.title.ilike(pattern),
            InvestigationNote.description.ilike(pattern),
            InvestigationNote.tags.ilike(pattern),
            InvestigationNote.author.ilike(pattern),
        )
    )
    if case_id:
        notes_query = notes_query.where(InvestigationNote.case_id == case_id)
    if not include_demo:
        notes_query = notes_query.where(InvestigationNote.is_demo.is_(False))
    for note in session.scalars(notes_query.limit(limit_per_category)):
        results.hits.append(
            SearchHit(
                category="Note",
                identifier=note.id[:8],
                title=note.title,
                subtitle=f"{note.category} · {note.author or 'unattributed'}",
                case_id=note.case_id,
                evidence_id=note.evidence_id or "",
                detail=note.description[:240],
            )
        )

    timeline_query = select(TimelineEvent).where(
        or_(
            TimelineEvent.description.ilike(pattern),
            TimelineEvent.original_timestamp.ilike(pattern),
            TimelineEvent.analyst_notes.ilike(pattern),
            TimelineEvent.timestamp_source.ilike(pattern),
        )
    )
    if case_id:
        timeline_query = timeline_query.where(TimelineEvent.case_id == case_id)
    if not include_demo:
        timeline_query = timeline_query.where(TimelineEvent.is_demo.is_(False))
    for event in session.scalars(timeline_query.limit(limit_per_category)):
        results.hits.append(
            SearchHit(
                category="Timeline",
                identifier=event.normalized_utc.strftime("%Y-%m-%d %H:%M:%S") if event.normalized_utc else "—",
                title=event.description,
                subtitle=f"{event.category} · {event.timestamp_source}",
                case_id=event.case_id,
                evidence_id=event.evidence_id or "",
                detail=event.original_timestamp,
            )
        )

    for hit in results.hits:
        results.counts[hit.category] = results.counts.get(hit.category, 0) + 1
    return results


def search_suggestions(session: Session, case_id: str, limit: int = 12) -> list[str]:
    """Small set of indexed values offered as quick filters."""
    values: list[str] = []
    rows = session.execute(
        select(Evidence.extension).where(Evidence.case_id == case_id).distinct().limit(limit)
    ).all()
    values.extend(row[0] for row in rows if row[0])
    tags = session.scalars(select(Evidence.tags).where(Evidence.case_id == case_id, Evidence.tags != "")).all()
    for tag_line in tags:
        values.extend(part.strip() for part in tag_line.split(",") if part.strip())
    return sorted(set(values))[:limit]
