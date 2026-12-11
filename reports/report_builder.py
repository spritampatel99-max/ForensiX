"""Assemble a complete, fact/interpretation-separated case report dataset."""

from __future__ import annotations

import json
import platform
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

import config
from core.audit_logger import verify_audit_chain, verify_custody_chain
from core.chain_of_custody import list_custody_events
from core.duplicate_detector import find_duplicates, group_summary
from core.notes_manager import list_notes
from core.timeutil import format_in_timezone, human_size, iso_utc, utcnow
from database.models import (
    AnalysisJob,
    Case,
    Evidence,
    EvidenceHash,
    GeneratedReport,
    MetadataRecord,
    TimelineEvent,
)
from core import timeline_engine


REPORT_SECTIONS = [
    "Case information",
    "Investigator information",
    "Investigation scope and objectives",
    "Evidence inventory",
    "Acquisition / import methodology",
    "Hashing methodology",
    "Evidence integrity verification",
    "File identification findings",
    "Metadata findings",
    "Timeline findings",
    "Duplicate analysis",
    "Chain of custody",
    "Analyst observations and notes",
    "Limitations",
    "Technical environment",
    "Conclusion",
    "Appendices",
]


def report_reference(case_number: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"FX-RPT-{stamp}-{abs(hash(case_number)) % 1000:03d}"


def _evidence_payload(session: Session, evidence: Evidence) -> dict[str, Any]:
    hashes = list(
        session.scalars(
            select(EvidenceHash)
            .where(EvidenceHash.evidence_id == evidence.id)
            .order_by(EvidenceHash.computed_at)
        )
    )
    metadata = list(
        session.scalars(
            select(MetadataRecord)
            .where(MetadataRecord.evidence_id == evidence.id)
            .order_by(MetadataRecord.category, MetadataRecord.id)
        )
    )
    grouped: dict[str, list[dict[str, str]]] = {}
    issues: list[dict[str, str]] = []
    for record in metadata:
        payload = {"key": record.key, "value": record.value, "source": record.source, "note": record.note}
        if record.category == "analysis_issue":
            issues.append(payload)
        else:
            grouped.setdefault(record.category, []).append(payload)
    return {
        "evidence_number": evidence.evidence_number,
        "original_filename": evidence.original_filename,
        "source_path": evidence.source_path,
        "stored_path": evidence.stored_path,
        "extension": evidence.extension,
        "detected_format": evidence.detected_format,
        "mime_type": evidence.mime_type,
        "size_bytes": evidence.size_bytes,
        "size_human": human_size(evidence.size_bytes),
        "sha256": evidence.sha256,
        "sha512": evidence.sha512,
        "imported_at_utc": iso_utc(evidence.imported_at),
        "source_timestamps": {
            "modified": evidence.source_mtime,
            "created_or_changed": evidence.source_ctime,
            "accessed": evidence.source_atime,
        },
        "import_status": evidence.import_status,
        "verification_status": evidence.verification_status,
        "imported_by": evidence.imported_by,
        "description": evidence.description,
        "tags": evidence.tags,
        "acquisition_notes": evidence.acquisition_notes,
        "is_demo": evidence.is_demo,
        "hashes": [
            {
                "algorithm": row.algorithm,
                "digest": row.digest,
                "source": row.source,
                "computed_at_utc": iso_utc(row.computed_at),
                "notes": row.notes,
            }
            for row in hashes
        ],
        "metadata": grouped,
        "analysis_issues": issues,
    }


def build_report_data(
    session: Session,
    case_id: str,
    *,
    evidence_ids: list[str] | None = None,
    include_metadata: bool = True,
    include_timeline: bool = True,
    include_custody: bool = True,
    include_notes: bool = True,
    include_duplicates: bool = True,
    include_manifest: bool = True,
    title: str | None = None,
    scope_text: str = "",
    objectives_text: str = "",
    conclusion_text: str = "",
    analyst_name: str = "",
    organization: str = "",
    timezone_name: str = "UTC",
    generated_by: str = "",
) -> dict[str, Any]:
    case = session.get(Case, case_id)
    if case is None:
        raise ValueError("Case not found.")

    evidence_query = select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.evidence_number)
    if evidence_ids is not None:
        evidence_query = evidence_query.where(Evidence.id.in_(evidence_ids))
    evidence_items = list(session.scalars(evidence_query))
    selected_ids = [item.id for item in evidence_items]

    timeline_events: list[TimelineEvent] = []
    if include_timeline:
        all_events = timeline_engine.list_events(session, case_id=case_id)
        timeline_events = [event for event in all_events if event.evidence_id in selected_ids or event.evidence_id is None]
    else:
        all_events = []

    custody_events = list_custody_events(session, case_id=case_id) if include_custody else []
    custody_verification = verify_custody_chain(session, case_id=case_id)
    audit_verification = verify_audit_chain(session)
    notes = list_notes(session, case_id=case_id, include_in_report_only=True, include_demo=True) if include_notes else []
    duplicates = find_duplicates(session, case_id=case_id) if include_duplicates else []
    duplicate_groups = [
        group for group in duplicates if all(item.id in selected_ids for item in group.items)
    ]

    notes_by_evidence: dict[str, list[dict[str, Any]]] = {}
    for note in notes:
        if evidence_ids is not None and note.evidence_id and note.evidence_id not in selected_ids:
            continue
        notes_by_evidence.setdefault(note.evidence_id or "case", []).append(
            {
                "title": note.title,
                "category": note.category,
                "description": note.description,
                "author": note.author,
                "created_at_utc": iso_utc(note.created_at),
                "tags": note.tags,
                "references": note.references,
            }
        )

    payload = {
        "report_reference": report_reference(case.case_number),
        "report_title": title or f"Digital Forensics Investigation Report — {case.case_number}",
        "generated_at_utc": iso_utc(utcnow()),
        "generated_at_display": format_in_timezone(utcnow(), timezone_name),
        "generated_by": generated_by,
        "app": {
            "name": config.APP_NAME,
            "version": config.VERSION,
            "release_date": config.RELEASE_DATE,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "timezone": timezone_name,
        "case": {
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
            "created_at_utc": iso_utc(case.created_at),
            "investigation_start_utc": iso_utc(case.investigation_start),
            "is_demo": case.is_demo,
        },
        "analyst": {"name": analyst_name or case.investigator, "organization": organization or case.organization},
        "scope_text": scope_text,
        "objectives_text": objectives_text,
        "conclusion_text": conclusion_text,
        "evidence": [_evidence_payload(session, item) for item in evidence_items],
        "timeline": timeline_engine.events_to_rows(timeline_events, timezone_name),
        "timeline_total": len(all_events),
        "custody": [
            {
                "event_id": event.id,
                "occurred_at_utc": iso_utc(event.occurred_at),
                "event_type": event.event_type,
                "description": event.description,
                "operator": event.operator,
                "evidence_id": event.evidence_id,
                "hash_algorithm": event.hash_algorithm,
                "hash_value": event.hash_value,
                "previous_hash": event.previous_hash,
                "event_hash": event.event_hash,
                "app_version": event.app_version,
            }
            for event in custody_events
        ],
        "custody_verification": custody_verification.to_dict(),
        "audit_verification": audit_verification.to_dict(),
        "duplicates": [group_summary(group) for group in duplicate_groups],
        "notes": notes_by_evidence,
        "notes_total": len(notes),
        "analysis_jobs": [
            {
                "job_type": job.job_type,
                "status": job.status,
                "started_at_utc": iso_utc(job.started_at),
                "completed_at_utc": iso_utc(job.completed_at),
                "error": job.error,
            }
            for job in session.scalars(
                select(AnalysisJob).where(AnalysisJob.case_id == case_id).order_by(AnalysisJob.created_at)
            )
        ],
        "sections": REPORT_SECTIONS,
        "disclaimer": config.DISCLAIMER,
        "limitations": [
            "Evidence was imported as file-level copies. This is not a bit-for-bit forensic disk image and does not capture deleted data, slack space or raw disk sectors.",
            "Normal operating-system copying does not preserve every filesystem attribute; recorded timestamps reflect what the source filesystem exposed at import time.",
            "Hash matches show that observed byte sequences are identical. They do not independently prove origin, ownership, authenticity or complete history.",
            "Metadata such as EXIF, Office author fields and email headers is self-reported and can be edited or forged.",
            "Timestamps are normalised to UTC. Values without a timezone are marked as naive and were not assigned an invented offset.",
            "The hash-chained custody log can reveal modification of stored events, but a local SQLite database and application code can still be altered by an administrator.",
            "Automated observations are not confirmed forensic conclusions; analyst notes and conclusions are clearly separated in this report.",
        ],
        "include_metadata": include_metadata,
        "include_timeline": include_timeline,
        "include_custody": include_custody,
        "include_notes": include_notes,
        "include_duplicates": include_duplicates,
        "include_manifest": include_manifest,
        "content_included": {
            "metadata": include_metadata,
            "timeline": include_timeline,
            "custody": include_custody,
            "notes": include_notes,
            "duplicates": include_duplicates,
            "manifest": include_manifest,
        },
    }
    return payload


def manifest_lines(evidence_items: list[dict[str, Any]]) -> list[str]:
    lines = []
    for item in evidence_items:
        lines.append(f"{item['sha256']}  {item['evidence_number']}/{item['original_filename']}")
    return lines


def record_report(
    session: Session,
    *,
    case_id: str,
    path: Path,
    report_type: str,
    file_format: str,
    sha256: str,
    size_bytes: int,
    generated_by: str,
    is_demo: bool = False,
) -> GeneratedReport:
    report = GeneratedReport(
        case_id=case_id,
        report_type=report_type,
        file_format=file_format,
        path=str(path),
        sha256=sha256,
        size_bytes=size_bytes,
        generated_by=generated_by,
        is_demo=is_demo,
    )
    session.add(report)
    return report
