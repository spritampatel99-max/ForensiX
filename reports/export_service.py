"""Report/export orchestration: PDF, HTML, JSON, CSV bundle and manifest."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

import config
from core.audit_logger import append_audit_event, append_custody_event
from core.timeutil import human_size, utcnow
from database.models import Case
from reports.html_generator import write_html_report
from reports.manifest_generator import build_manifest_json, build_manifest_text, write_manifest
from reports.pdf_generator import write_pdf_report
from reports.report_builder import build_report_data, record_report


class ReportError(ValueError):
    pass


def _stem(case: Case, report_type: str) -> str:
    safe_number = re.sub(r"[^A-Za-z0-9._-]+", "_", case.case_number)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_type = re.sub(r"[^A-Za-z0-9._-]+", "_", report_type)
    return f"{safe_number}_{safe_type}_{stamp}"


def _csv_safe(value: Any) -> str:
    text = str(value if value is not None else "")
    if text[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def write_json_export(data: dict[str, Any], path: Path) -> dict[str, Any]:
    payload = dict(data)
    payload["manifest"] = build_manifest_json(data)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return {
        "path": path,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "size_bytes": path.stat().st_size,
        "format": "json",
    }


def write_csv_bundle(data: dict[str, Any], path: Path) -> dict[str, Any]:
    """Write a ZIP containing separate CSV files plus the hash manifest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        def csv_bytes(rows: list[list[Any]]) -> bytes:
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerows(rows)
            return buffer.getvalue().encode("utf-8-sig")

        evidence_rows = [["evidence_number", "filename", "format", "mime_type", "size_bytes", "sha256", "verification", "imported_at_utc"]]
        for item in data["evidence"]:
            evidence_rows.append([
                item["evidence_number"], _csv_safe(item["original_filename"]), _csv_safe(item["detected_format"]),
                item["mime_type"], item["size_bytes"], item["sha256"], item["verification_status"],
                item["imported_at_utc"],
            ])
        archive.writestr("evidence_inventory.csv", csv_bytes(evidence_rows))

        timeline_rows = [["timestamp_utc", "original_timestamp", "quality", "category", "description", "source", "confidence", "evidence_id"]]
        for event in data["timeline"]:
            timeline_rows.append([
                event["timestamp_utc"], _csv_safe(event["original_timestamp"]), event["timestamp_quality"],
                _csv_safe(event["category"]), _csv_safe(event["description"]), _csv_safe(event["source"]),
                event["confidence"], event["evidence_id"],
            ])
        archive.writestr("timeline.csv", csv_bytes(timeline_rows))

        custody_rows = [["event_id", "occurred_at_utc", "event_type", "description", "operator", "hash_value", "event_hash", "previous_hash"]]
        for event in data["custody"]:
            custody_rows.append([
                event["event_id"], event["occurred_at_utc"], _csv_safe(event["event_type"]),
                _csv_safe(event["description"]), _csv_safe(event["operator"]),
                event["hash_value"], event["event_hash"], event["previous_hash"],
            ])
        archive.writestr("chain_of_custody.csv", csv_bytes(custody_rows))

        note_rows = [["title", "category", "author", "created_at_utc", "description", "references"]]
        for owner, notes in data["notes"].items():
            for note in notes:
                note_rows.append([
                    _csv_safe(note["title"]), _csv_safe(note["category"]), _csv_safe(note["author"]),
                    note["created_at_utc"], _csv_safe(note["description"]), _csv_safe(note["references"]),
                ])
        archive.writestr("analyst_notes.csv", csv_bytes(note_rows))

        metadata_rows = [["evidence_number", "category", "field", "value", "source"]]
        for item in data["evidence"]:
            for category, records in item["metadata"].items():
                for record in records:
                    metadata_rows.append([
                        item["evidence_number"], _csv_safe(category), _csv_safe(record["key"]),
                        _csv_safe(record["value"]), _csv_safe(record["source"]),
                    ])
        archive.writestr("metadata.csv", csv_bytes(metadata_rows))

        duplicate_rows = [["sha256", "size_bytes", "copies", "evidence_numbers"]]
        for group in data["duplicates"]:
            duplicate_rows.append([
                group["sha256"], group["size_bytes"], group["count"],
                _csv_safe(", ".join(entry["evidence_number"] for entry in group["items"])),
            ])
        archive.writestr("duplicates.csv", csv_bytes(duplicate_rows))

        archive.writestr("sha256_manifest.txt", build_manifest_text(data).encode("utf-8"))
        archive.writestr("report_metadata.json", build_manifest_json(data).encode("utf-8"))

    return {
        "path": path,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "size_bytes": path.stat().st_size,
        "format": "csv_bundle",
    }


def generate_report(
    session: Session,
    case_id: str,
    *,
    file_format: str,
    report_type: str = "full_case",
    output_dir: str | Path | None = None,
    **data_kwargs,
) -> dict[str, Any]:
    case = session.get(Case, case_id)
    if case is None:
        raise ReportError("Case not found.")
    file_format = file_format.lower()
    if file_format not in {"pdf", "html", "json", "csv"}:
        raise ReportError("Unsupported report format.")

    data = build_report_data(session, case_id=case_id, **data_kwargs)
    directory = Path(output_dir) if output_dir else config.REPORTS_DIR / case_id
    directory.mkdir(parents=True, exist_ok=True)
    stem = _stem(case, report_type)
    generated_by = data.get("generated_by") or "operator"

    if file_format == "pdf":
        try:
            result = write_pdf_report(data, directory / f"{stem}.pdf")
        except ImportError as exc:
            raise ReportError("PDF generation requires ReportLab (see requirements.txt).") from exc
    elif file_format == "html":
        result = write_html_report(data, directory / f"{stem}.html")
    elif file_format == "json":
        result = write_json_export(data, directory / f"{stem}.json")
    else:
        result = write_csv_bundle(data, directory / f"{stem}.csv.zip")

    report = record_report(
        session,
        case_id=case_id,
        path=result["path"],
        report_type=report_type,
        file_format=result["format"],
        sha256=result["sha256"],
        size_bytes=result["size_bytes"],
        generated_by=generated_by,
        is_demo=case.is_demo,
    )
    session.flush()

    manifest = None
    if data.get("include_manifest"):
        manifest = write_manifest(data, directory, stem)

    append_custody_event(
        session,
        case_id=case_id,
        event_type="Report generated",
        description=(
            f"{file_format.upper()} report generated ({report_type}); "
            f"{len(data['evidence'])} evidence item(s) included."
        ),
        operator=generated_by,
        destination=str(result["path"]),
        hash_algorithm="sha256",
        hash_value=result["sha256"],
        is_demo=case.is_demo,
    )
    append_audit_event(
        session,
        event_type="report_generated",
        actor=generated_by,
        case_id=case_id,
        description=f"{file_format.upper()} report generated for {case.case_number}.",
        payload={
            "report_id": report.id,
            "format": file_format,
            "scope": report_type,
            "path": str(result["path"]),
            "sha256": result["sha256"],
        },
        is_demo=case.is_demo,
    )
    session.flush()
    result["report_id"] = report.id
    result["manifest"] = manifest
    return result


def list_reports(session: Session, case_id: str | None = None, include_demo: bool = True):
    from sqlalchemy import select

    from database.models import GeneratedReport

    query = select(GeneratedReport)
    if case_id:
        query = query.where(GeneratedReport.case_id == case_id)
    if not include_demo:
        query = query.where(GeneratedReport.is_demo.is_(False))
    return list(session.scalars(query.order_by(GeneratedReport.generated_at.desc())))
