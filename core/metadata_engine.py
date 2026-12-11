"""Unified metadata extraction pipeline.

Runs the appropriate read-only analyzer(s), stores every extracted field with
its source, records failures against the evidence, and creates timeline events
for timestamp candidates.  Re-running analysis replaces tool-generated
metadata/timeline rows but never touches analyst notes or the evidence file.
"""

from __future__ import annotations

import json
import os
import stat as stat_module
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from analyzers.archive_analyzer import analyze_archive
from analyzers.base import AnalysisOutput
from analyzers.browser_artifact_analyzer import analyze_browser_artifacts
from analyzers.document_analyzer import analyze_office
from analyzers.email_analyzer import parse_email
from analyzers.image_analyzer import analyze_image
from analyzers.pdf_analyzer import analyze_pdf
from analyzers.sqlite_analyzer import analyze_sqlite
from analyzers.text_analyzer import analyze_text
from analyzers.windows_artifact_analyzer import analyze_windows_artifacts
from core.audit_logger import append_audit_event, append_custody_event
from core.file_identifier import Identification, identify_file
from core.timeutil import iso_utc, parse_timestamp, utcnow
from core import timeline_engine
from database.models import AnalysisJob, AnalysisResult, Evidence, MetadataRecord

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".jpe", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".ico"}
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
TEXT_EXTENSIONS = {
    ".txt", ".log", ".md", ".csv", ".tsv", ".json", ".xml", ".ini", ".cfg", ".conf",
    ".yaml", ".yml", ".html", ".htm", ".js", ".py", ".ps1", ".bat", ".sh", ".sql",
}
SQLITE_EXTENSIONS = {".sqlite", ".sqlite3", ".db", ".db3"}


def _general_fields(evidence: Evidence, identification: Identification) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="general_metadata", category="general")
    output.add("Evidence number", evidence.evidence_number, source="ForensiX record")
    output.add("Original filename", evidence.original_filename, source="import record")
    output.add("Extension", evidence.extension or "(none)", source="import record")
    output.add("Detected format", identification.detected_format, source="signature identification")
    output.add("MIME type (detected)", identification.mime_type, source="signature identification")
    output.add("MIME type (recorded at import)", evidence.mime_type, source="import record")
    output.add("Size (bytes)", evidence.size_bytes, source="stored copy", value_type="integer")
    output.add("SHA-256", evidence.sha256, source="stored copy")
    if evidence.sha512:
        output.add("SHA-512", evidence.sha512, source="stored copy")
    output.add("Imported at (UTC)", iso_utc(evidence.imported_at), source="ForensiX record")
    output.add("Imported by", evidence.imported_by, source="ForensiX record")
    output.add("Import status", evidence.import_status, source="ForensiX record")
    output.add("Verification status", evidence.verification_status, source="ForensiX record")
    output.add("Source directory", str(Path(evidence.source_path).parent), source="import record")
    output.add("Extension/format mismatch", "yes" if identification.mismatch else "no", source="signature comparison", value_type="boolean")
    if identification.warning:
        output.warn(identification.warning)

    output.add("Source modified time", evidence.source_mtime or "unavailable", source="source filesystem at import")
    output.add("Source status-change time", evidence.source_ctime or "unavailable", source="source filesystem at import")
    output.add("Source accessed time", evidence.source_atime or "unavailable", source="source filesystem at import")
    output.notes.append(
        "Filesystem timestamp meanings differ by OS/filesystem. On Windows, ctime is a creation time; "
        "on many Unix filesystems it records inode metadata change, not creation."
    )

    for label, value, confidence in (
        ("Source filesystem modified time", evidence.source_mtime, "High"),
        ("Source filesystem created/status-change time", evidence.source_ctime, "Medium"),
        ("Source filesystem accessed time", evidence.source_atime, "Low"),
    ):
        if value:
            parsed, quality = parse_timestamp(value)
            if parsed is not None:
                output.add_timestamp(
                    label,
                    value,
                    source="source filesystem at import",
                    method="File stat captured during import; value preserved as recorded",
                    category="Filesystem",
                    confidence=confidence,
                )

    try:
        stored_stat = os.stat(evidence.stored_path)
        output.add("Stored copy modified time (UTC)", iso_utc(utcnow().fromtimestamp(stored_stat.st_mtime)), source="vault filesystem")
        if hasattr(stored_stat, "st_file_attributes"):
            output.add("Windows file attributes", hex(stored_stat.st_file_attributes), source="vault filesystem")
        try:
            output.add("Stored copy mode", stat_module.filemode(stored_stat.st_mode), source="vault filesystem")
        except (AttributeError, ValueError):
            output.add("Stored copy mode", oct(stored_stat.st_mode), source="vault filesystem")
    except OSError as exc:
        output.warn(f"Stored copy attributes could not be read: {exc}")

    if identification.expected_extensions:
        output.add("Expected extensions for detected format", ", ".join(identification.expected_extensions), source="signature table")
    if identification.signature_hex:
        output.add("Header bytes", identification.signature_hex, source="signature read (first 32 bytes)")
    output.add("Identification method", identification.signature_method, source="signature table")
    output.add("Identification confidence", identification.confidence, source="signature table")
    return output


def choose_analyzers(evidence: Evidence, identification: Identification) -> list[str]:
    extension = (evidence.extension or "").lower()
    detected = (identification.detected_format or "").lower()
    chosen: list[str] = []

    if extension in IMAGE_EXTENSIONS or detected.startswith(("jpeg", "png", "gif", "bmp", "tiff", "webp")):
        chosen.append("image")
    if extension == ".pdf" or detected.startswith("pdf"):
        chosen.append("pdf")
    office_by_content = any(marker in detected for marker in ("docx", "xlsx", "pptx"))
    if extension in OFFICE_EXTENSIONS or office_by_content:
        chosen.append("office")
    if extension == ".eml" or detected.startswith("email"):
        chosen.append("email")
    if extension in {".zip", ".gz", ".7z", ".rar"} and extension == ".zip":
        chosen.append("archive")
    if extension in SQLITE_EXTENSIONS or detected.startswith("sqlite"):
        chosen.append("sqlite")
        chosen.append("browser")
    windows_markers = ("windows", "prefetch", "event log", "registry hive", "shell link")
    if extension in {".lnk", ".pf", ".evtx", ".hive"} or any(m in detected for m in windows_markers):
        chosen.append("windows")
    elif (Path(evidence.original_filename).name.upper() in {"SYSTEM", "SOFTWARE", "SAM", "SECURITY", "NTUSER.DAT"}
          or detected.startswith("windows registry")):
        chosen.append("windows")
    if extension in TEXT_EXTENSIONS or detected.startswith(("plain text", "json", "xml", "html", "delimited", "text")):
        if "text" not in chosen:
            chosen.append("text")
    return chosen


def run_analyzer(name: str, path: str) -> AnalysisOutput:
    if name == "image":
        return analyze_image(path)
    if name == "pdf":
        return analyze_pdf(path)
    if name == "office":
        return analyze_office(path)
    if name == "email":
        return parse_email(path)
    if name == "archive":
        return analyze_archive(path)
    if name == "sqlite":
        return analyze_sqlite(path)
    if name == "browser":
        return analyze_browser_artifacts(path)
    if name == "text":
        return analyze_text(path)
    if name == "windows":
        return analyze_windows_artifacts(path)
    raise ValueError(f"Unknown analyzer: {name}")


def _store_output(session: Session, evidence: Evidence, output: AnalysisOutput) -> None:
    for field in output.fields:
        session.add(
            MetadataRecord(
                evidence_id=evidence.id,
                category=output.category,
                key=field.key[:255],
                value=field.value,
                value_type=field.value_type,
                source=field.source,
                note=field.note,
            )
        )
    for warning in output.warnings:
        session.add(
            MetadataRecord(
                evidence_id=evidence.id,
                category="analysis_issue",
                key="warning",
                value=warning,
                source=output.analyzer,
            )
        )
    for error in output.errors:
        session.add(
            MetadataRecord(
                evidence_id=evidence.id,
                category="analysis_issue",
                key="error",
                value=error,
                source=output.analyzer,
            )
        )


def analyze_evidence(
    session: Session,
    evidence_id: str,
    *,
    operator: str = "operator",
    create_timeline: bool = True,
    is_demo: bool | None = None,
) -> dict[str, Any]:
    """Run the full metadata pipeline for one evidence item.

    Returns a summary dict; failures are represented in the dict and stored on
    the analysis job rather than raised.
    """
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise ValueError("Evidence record not found.")
    if is_demo is None:
        is_demo = evidence.is_demo

    job = AnalysisJob(
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        job_type="metadata_extraction",
        status="running",
        operator=operator,
        started_at=utcnow(),
    )
    session.add(job)
    session.flush()

    summary: dict[str, Any] = {
        "job_id": job.id,
        "evidence_id": evidence.id,
        "fields": 0,
        "timeline_events": 0,
        "warnings": [],
        "errors": [],
        "analyzers": [],
    }

    try:
        stored_path = Path(evidence.stored_path)
        if not stored_path.is_file():
            raise FileNotFoundError("Stored evidence copy is missing from the vault.")
        identification = identify_file(stored_path, filename_extension=evidence.extension)
        if identification.error:
            summary["warnings"].append(identification.error)
        summary["identification"] = {
            "detected_format": identification.detected_format,
            "mime_type": identification.mime_type,
            "mismatch": identification.mismatch,
            "warning": identification.warning,
            "confidence": identification.confidence,
        }

        # Replace previous tool-generated metadata and machine timeline events.
        for record in list(session.scalars(select(MetadataRecord).where(MetadataRecord.evidence_id == evidence.id))):
            session.delete(record)
        session.flush()
        if create_timeline:
            timeline_engine.delete_generated_events_for_evidence(session, evidence.id)
            session.flush()

        outputs: list[AnalysisOutput] = [_general_fields(evidence, identification)]

        # Persist the import event on the timeline (useful anchor, high confidence).
        if create_timeline:
            timeline_engine.add_event(
                session,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                description=f"Evidence imported: {evidence.evidence_number} {evidence.original_filename}",
                original_timestamp=iso_utc(evidence.imported_at) or "",
                timestamp_source="ForensiX import record",
                extraction_method="Import timestamp recorded by the application (UTC)",
                category="Import",
                confidence="High",
                is_demo=is_demo,
            )

        for analyzer_name in choose_analyzers(evidence, identification):
            output = run_analyzer(analyzer_name, str(stored_path))
            outputs.append(output)
            summary["analyzers"].append(analyzer_name)
            summary["warnings"].extend(output.warnings)
            summary["errors"].extend(output.errors)

        for output in outputs:
            _store_output(session, evidence, output)
            summary["fields"] += len(output.fields)
            if create_timeline:
                for candidate in output.timestamps:
                    parsed, quality = parse_timestamp(candidate.original_value)
                    if parsed is None:
                        session.add(
                            MetadataRecord(
                                evidence_id=evidence.id,
                                category="analysis_issue",
                                key="invalid_timestamp",
                                value=f"{candidate.description}: {candidate.original_value} ({quality})",
                                source=output.analyzer,
                            )
                        )
                        summary["warnings"].append(
                            f"Timestamp could not be parsed and was not added to the timeline: "
                            f"{candidate.description} = {candidate.original_value}"
                        )
                        continue
                    timeline_engine.add_event(
                        session,
                        case_id=evidence.case_id,
                        evidence_id=evidence.id,
                        description=candidate.description,
                        original_timestamp=candidate.original_value,
                        timestamp_source=candidate.source,
                        extraction_method=candidate.extraction_method,
                        category=candidate.category,
                        confidence=candidate.confidence,
                        quality=quality,
                        is_demo=is_demo,
                        normalized_utc=parsed,
                    )
                    summary["timeline_events"] += 1

        # Preserve a structured snapshot for reporting and debugging.
        session.add(
            AnalysisResult(
                job_id=job.id,
                evidence_id=evidence.id,
                result_type="metadata_snapshot",
                payload_json=json.dumps(
                    {
                        "identification": summary.get("identification"),
                        "analyzers": summary["analyzers"],
                        "warnings": summary["warnings"],
                        "errors": summary["errors"],
                        "stored_size": evidence.size_bytes,
                    },
                    ensure_ascii=False,
                ),
            )
        )

        job.status = "completed"
        job.completed_at = utcnow()
        job.details_json = json.dumps(summary, ensure_ascii=False)

        append_custody_event(
            session,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            event_type="Metadata extracted",
            description=(
                f"{evidence.evidence_number}: {summary['fields']} metadata fields and "
                f"{summary['timeline_events']} timeline events recorded."
            ),
            operator=operator,
            hash_algorithm="sha256",
            hash_value=evidence.sha256,
            is_demo=is_demo,
        )
        append_audit_event(
            session,
            event_type="metadata_extracted",
            actor=operator,
            case_id=evidence.case_id,
            description=f"Metadata extracted for {evidence.evidence_number} ({evidence.original_filename}).",
            payload={
                "evidence_id": evidence.id,
                "analyzers": summary["analyzers"],
                "fields": summary["fields"],
                "timeline_events": summary["timeline_events"],
                "errors": summary["errors"],
            },
            is_demo=is_demo,
        )
        session.flush()
        summary["ok"] = True
    except Exception as exc:
        job.status = "failed"
        job.completed_at = utcnow()
        job.error = str(exc)
        summary["ok"] = False
        summary["errors"].append(str(exc))
        try:
            session.add(
                MetadataRecord(
                    evidence_id=evidence.id,
                    category="analysis_issue",
                    key="fatal_error",
                    value=str(exc),
                    source="analysis pipeline",
                )
            )
            append_audit_event(
                session,
                event_type="analysis_failed",
                actor=operator,
                case_id=evidence.case_id,
                description=f"Analysis failed for {evidence.evidence_number}: {exc}",
                payload={"evidence_id": evidence.id, "error": str(exc)},
                is_demo=is_demo,
            )
        except Exception:
            # Audit failure must not hide the original analysis error.
            summary["warnings"].append("The failure could not be written to the audit log.")
        session.flush()
    return summary


def analyze_case(
    session: Session,
    case_id: str,
    *,
    operator: str = "operator",
    progress_cb=None,
) -> list[dict[str, Any]]:
    evidence_items = list(
        session.scalars(select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.evidence_number))
    )
    results = []
    for index, evidence in enumerate(evidence_items, start=1):
        if progress_cb:
            progress_cb(index, len(evidence_items), evidence.evidence_number)
        results.append(analyze_evidence(session, evidence.id, operator=operator))
    return results


def grouped_metadata(session: Session, evidence_id: str) -> dict[str, list[MetadataRecord]]:
    grouped: dict[str, list[MetadataRecord]] = {}
    for record in session.scalars(
        select(MetadataRecord).where(MetadataRecord.evidence_id == evidence_id).order_by(MetadataRecord.id)
    ):
        grouped.setdefault(record.category, []).append(record)
    return grouped
