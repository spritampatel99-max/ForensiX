"""Global investigation search across cases, evidence, metadata and notes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import re

from sqlalchemy import or_, select, text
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


def _fts_evidence(session: Session, query_text: str, *, case_id: str | None, include_demo: bool, limit: int) -> list[Evidence]:
    """FTS5 token-prefix search over evidence columns; [] if FTS unavailable."""
    tokens = [t for t in re.findall(r"[A-Za-z0-9_]+", query_text.lower()) if len(t) >= 2]
    if not tokens:
        return []
    match = " OR ".join(f'"{t}"*' for t in tokens)
    try:
        stmt = text(
            "SELECT e.id FROM evidence_fts f JOIN evidence e ON e.rowid = f.rowid "
            "WHERE evidence_fts MATCH :match "
            + ("AND e.case_id = :case_id " if case_id else "")
            + ("" if include_demo else "AND e.is_demo = 0 ")
            + "LIMIT :limit"
        )
        params: dict[str, Any] = {"match": match, "limit": limit}
        if case_id:
            params["case_id"] = case_id
        ids = [row[0] for row in session.execute(stmt, params).all()]
    except Exception:
        return []
    if not ids:
        return []
    items = list(session.scalars(select(Evidence).where(Evidence.id.in_(ids))))
    order = {eid: i for i, eid in enumerate(ids)}
    return sorted(items, key=lambda e: order.get(e.id, 9999))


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
    pattern = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

    case_query = select(Case).where(
        or_(
            Case.case_number.ilike(pattern, escape="\\"),
            Case.title.ilike(pattern, escape="\\"),
            Case.description.ilike(pattern, escape="\\"),
            Case.investigator.ilike(pattern, escape="\\"),
            Case.tags.ilike(pattern, escape="\\"),
            Case.reference_number.ilike(pattern, escape="\\"),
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
            Evidence.original_filename.ilike(pattern, escape="\\"),
            Evidence.evidence_number.ilike(pattern, escape="\\"),
            Evidence.sha256.ilike(pattern, escape="\\"),
            Evidence.sha512.ilike(pattern, escape="\\"),
            Evidence.source_path.ilike(pattern, escape="\\"),
            Evidence.detected_format.ilike(pattern, escape="\\"),
            Evidence.tags.ilike(pattern, escape="\\"),
            Evidence.description.ilike(pattern, escape="\\"),
            Evidence.mime_type.ilike(pattern, escape="\\"),
        )
    )
    if case_id:
        evidence_query = evidence_query.where(Evidence.case_id == case_id)
    if not include_demo:
        evidence_query = evidence_query.where(Evidence.is_demo.is_(False))
    seen_evidence: set[str] = set()
    for evidence in session.scalars(evidence_query.limit(limit_per_category)):
        seen_evidence.add(evidence.id)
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
    # FTS5 supplement: token-prefix matches the ILIKE substring pass can miss
    # (e.g. multi-word queries), de-duplicated against hits above.
    for evidence in _fts_evidence(session, text, case_id=case_id, include_demo=include_demo, limit=limit_per_category):
        if evidence.id in seen_evidence:
            continue
        seen_evidence.add(evidence.id)
        results.hits.append(
            SearchHit(
                category="Evidence",
                identifier=evidence.evidence_number,
                title=evidence.original_filename,
                subtitle=f"{evidence.detected_format} · {evidence.size_bytes} bytes · {evidence.verification_status} · FTS5",
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                detail=evidence.sha256,
            )
        )

    metadata_query = (
        select(MetadataRecord, Evidence)
        .join(Evidence, MetadataRecord.evidence_id == Evidence.id)
        .where(or_(MetadataRecord.key.ilike(pattern, escape="\\"), MetadataRecord.value.ilike(pattern, escape="\\")))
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
            InvestigationNote.title.ilike(pattern, escape="\\"),
            InvestigationNote.description.ilike(pattern, escape="\\"),
            InvestigationNote.tags.ilike(pattern, escape="\\"),
            InvestigationNote.author.ilike(pattern, escape="\\"),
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
            TimelineEvent.description.ilike(pattern, escape="\\"),
            TimelineEvent.original_timestamp.ilike(pattern, escape="\\"),
            TimelineEvent.analyst_notes.ilike(pattern, escape="\\"),
            TimelineEvent.timestamp_source.ilike(pattern, escape="\\"),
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
