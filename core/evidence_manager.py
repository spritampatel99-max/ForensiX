"""Evidence import and vault management.

Import is deliberately conservative:

1. fingerprint the source (size + mtime + readability);
2. hash the source with SHA-256;
3. stream-copy it into the case vault through a ``.partial`` file;
4. hash the stored copy and compare both digests;
5. create evidence/hash records and hash-chained custody events.

The source file is only ever opened for reading.  Copying a file is **not** a
forensic disk image: it does not capture slack space, deleted data, raw disk
sectors or every filesystem attribute.  The UI and reports say so explicitly.
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Sequence

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

import config
from core.audit_logger import append_audit_event, append_custody_event
from core.file_identifier import identify_file
from core.hash_engine import HashOutcome, compare_digests, hash_file
from core.timeutil import human_size, utcnow
from database.models import Case, Evidence, EvidenceHash, MetadataRecord

_import_lock = threading.Lock()

SAFE_FILENAME = re.compile(r"[^A-Za-z0-9._\- ()\[\]]+")


class EvidenceError(ValueError):
    pass


@dataclass
class SourceCandidate:
    path: Path
    size: int = 0
    extension: str = ""
    readable: bool = True
    is_symlink: bool = False
    error: str = ""


@dataclass
class ImportIssue:
    path: str
    error: str
    severity: str = "error"


@dataclass
class ImportResult:
    evidence: list[Evidence] = field(default_factory=list)
    issues: list[ImportIssue] = field(default_factory=list)
    cancelled: bool = False
    source_bytes: int = 0
    stored_bytes: int = 0

    @property
    def imported_count(self) -> int:
        return len(self.evidence)


def safe_storage_path(base: Path, *parts: str) -> Path:
    """Join child paths and refuse anything that escapes ``base``."""
    base_resolved = base.resolve()
    candidate = base_resolved.joinpath(*[str(p) for p in parts]).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise EvidenceError("Unsafe path: the target is outside the evidence vault.")
    return candidate


def sanitize_filename(name: str, fallback: str = "evidence") -> str:
    name = Path(name or "").name
    name = SAFE_FILENAME.sub("_", name).strip(" .")
    if not name:
        name = fallback
    if len(name) > 180:
        stem, dot, suffix = name.rpartition(".")
        if dot and len(suffix) <= 16:
            name = stem[:160] + "." + suffix
        else:
            name = name[:180]
    return name


def case_evidence_dir(case_id: str) -> Path:
    directory = config.CASES_DIR / case_id / "evidence"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _unique_target(directory: Path, evidence_id: str, filename: str) -> Path:
    target = safe_storage_path(directory, f"{evidence_id}__{filename}")
    if target.exists():
        # Extremely unlikely (UUID collision) but never overwrite evidence.
        target = safe_storage_path(directory, f"{evidence_id}__{uuid.uuid4().hex[:8]}__{filename}")
    return target


def collect_paths(
    paths: Iterable[str | Path],
    *,
    recursive: bool = True,
    max_files: int = config.MAX_IMPORT_FILES,
) -> tuple[list[SourceCandidate], list[ImportIssue]]:
    """Expand files and folders without following symbolic links."""
    candidates: list[SourceCandidate] = []
    issues: list[ImportIssue] = []
    seen: set[str] = set()

    def add(candidate_path: Path) -> None:
        key = str(candidate_path).lower()
        if key in seen:
            return
        seen.add(key)
        if len(candidates) >= max_files:
            issues.append(ImportIssue(str(candidate_path), f"Import limit of {max_files} files reached.", "warning"))
            return
        try:
            is_link = candidate_path.is_symlink()
            stat = candidate_path.stat()
            candidates.append(
                SourceCandidate(
                    path=candidate_path,
                    size=stat.st_size,
                    extension=candidate_path.suffix.lower(),
                    readable=os.access(candidate_path, os.R_OK),
                    is_symlink=is_link,
                    error="Symbolic links are not followed automatically." if is_link else "",
                )
            )
        except PermissionError:
            issues.append(ImportIssue(str(candidate_path), "Permission denied while reading file attributes."))
        except OSError as exc:
            issues.append(ImportIssue(str(candidate_path), f"Could not access path: {exc.strerror or exc}"))

    for raw in paths:
        path = Path(raw)
        try:
            if path.is_symlink():
                issues.append(ImportIssue(str(path), "Symbolic links are not followed automatically.", "warning"))
                continue
            if path.is_dir():
                walker = path.rglob("*") if recursive else path.glob("*")
                for child in sorted(walker, key=lambda p: str(p).lower()):
                    try:
                        if child.is_symlink():
                            issues.append(ImportIssue(str(child), "Symbolic link skipped.", "warning"))
                            continue
                        if child.is_file():
                            add(child)
                    except OSError as exc:
                        issues.append(ImportIssue(str(child), f"Could not inspect path: {exc}"))
            elif path.is_file():
                add(path)
            else:
                issues.append(ImportIssue(str(path), "Path does not exist or is not a regular file."))
        except OSError as exc:
            issues.append(ImportIssue(str(path), f"Could not inspect path: {exc.strerror or exc}"))
    return candidates, issues


def next_evidence_number(session: Session, case_id: str) -> str:
    existing = session.scalars(
        select(Evidence.evidence_number).where(Evidence.case_id == case_id)
    ).all()
    used = set()
    for number in existing:
        match = re.search(r"(\d+)$", number or "")
        if match:
            used.add(int(match.group(1)))
    candidate = 1
    while candidate in used:
        candidate += 1
    return f"EVD-{candidate:04d}"


def _copy_streaming(source: Path, destination: Path, cancel_cb=None) -> None:
    """Copy through a partial file, then atomically rename into place."""
    partial = destination.with_name(destination.name + ".partial")
    try:
        with source.open("rb") as src, partial.open("wb") as dst:
            while True:
                if cancel_cb is not None and cancel_cb():
                    raise InterruptedError("Import cancelled")
                chunk = src.read(config.HASH_CHUNK_SIZE)
                if not chunk:
                    break
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        # Preserve what a normal OS copy preserves; documented as non-forensic.
        try:
            shutil.copystat(source, partial, follow_symlinks=False)
        except OSError:
            pass
        if destination.exists():
            raise EvidenceError("Refusing to overwrite an existing evidence file.")
        os.replace(partial, destination)
    finally:
        if partial.exists():
            try:
                partial.unlink()
            except OSError:
                pass


def import_files(
    session: Session,
    *,
    case_id: str,
    paths: Sequence[str | Path],
    operator: str = "operator",
    description: str = "",
    tags: str = "",
    acquisition_notes: str = "",
    compute_sha512: bool = False,
    is_demo: bool = False,
    recursive: bool = True,
    cancel_cb: Callable[[], bool] | None = None,
    progress_cb: Callable[[int, int, str], None] | None = None,
) -> ImportResult:
    case = session.get(Case, case_id)
    if case is None:
        raise EvidenceError("Select an existing case before importing evidence.")

    candidates, issues = collect_paths(paths, recursive=recursive)
    result = ImportResult(issues=issues)
    if not candidates:
        return result

    algorithms = ["sha256", "sha512"] if compute_sha512 else ["sha256"]
    total = len(candidates)

    for index, candidate in enumerate(candidates, start=1):
        if cancel_cb is not None and cancel_cb():
            result.cancelled = True
            result.issues.append(ImportIssue(str(candidate.path), "Remaining files were not imported (cancelled).", "warning"))
            break
        if progress_cb is not None:
            progress_cb(index, total, candidate.path.name)

        issues_before = len(result.issues)
        if candidate.is_symlink:
            result.issues.append(ImportIssue(str(candidate.path), "Symbolic link skipped."))
            continue
        if not candidate.readable:
            result.issues.append(ImportIssue(str(candidate.path), "File is not readable (permission denied)."))
            continue
        if candidate.size > 10 * 1024**4:
            result.issues.append(ImportIssue(str(candidate.path), "File exceeds the tested size envelope."))
            continue

        evidence_id = str(uuid.uuid4())
        evidence_number = next_evidence_number(session, case_id)
        filename = sanitize_filename(candidate.path.name)
        stored_path = _unique_target(case_evidence_dir(case_id), evidence_id, filename)

        source_fingerprint = _fingerprint(candidate.path)
        source_hash = hash_file(candidate.path, algorithms, cancel_cb=cancel_cb)

        if source_hash.status == "cancelled":
            result.cancelled = True
            break
        if not source_hash.ok:
            result.issues.append(ImportIssue(str(candidate.path), f"Source hashing failed: {source_hash.error}"))
            continue

        try:
            _copy_streaming(candidate.path, stored_path, cancel_cb=cancel_cb)
        except InterruptedError:
            result.cancelled = True
            break
        except (PermissionError, OSError, EvidenceError) as exc:
            result.issues.append(ImportIssue(str(candidate.path), f"Copy into the evidence vault failed: {exc}"))
            continue

        copy_hash = hash_file(stored_path, algorithms)
        comparison = compare_digests(source_hash.digest("sha256") or "", copy_hash.digest("sha256") or "")
        source_changed = fingerprint_changed(source_fingerprint, candidate.path)

        identification = identify_file(stored_path, filename_extension=candidate.path.suffix)
        import_status = "imported"
        verification = "Unverified"
        issue_note = ""

        if copy_hash.status == "cancelled":
            result.cancelled = True
            break
        if copy_hash.status != "ok":
            import_status = "failed"
            verification = "Failed"
            issue_note = f"Stored copy could not be hashed reliably: {copy_hash.error}"
        elif comparison != "match":
            import_status = "review_required"
            verification = "Mismatch"
            issue_note = "Source and stored-copy SHA-256 values differ. The copy must not be treated as authentic."
        elif source_changed:
            import_status = "review_required"
            verification = "Unverified"
            issue_note = "The source file changed while it was being imported. Review required."
        else:
            verification = "Verified"

        try:
            stat = stored_path.stat()
            stored_ctime = datetime.fromtimestamp(stat.st_ctime).isoformat()
        except OSError:
            stored_ctime = None

        try:
            src_stat = candidate.path.stat()
            source_mtime = datetime.fromtimestamp(src_stat.st_mtime).isoformat()
            source_ctime = datetime.fromtimestamp(src_stat.st_ctime).isoformat()
            source_atime = datetime.fromtimestamp(src_stat.st_atime).isoformat()
        except OSError:
            source_mtime = source_ctime = source_atime = None

        evidence = Evidence(
            id=evidence_id,
            case_id=case_id,
            evidence_number=evidence_number,
            original_filename=candidate.path.name,
            stored_filename=stored_path.name,
            source_path=str(candidate.path),
            stored_path=str(stored_path),
            extension=candidate.path.suffix.lower(),
            detected_format=identification.detected_format,
            mime_type=identification.mime_type,
            size_bytes=stored_path.stat().st_size if stored_path.exists() else candidate.size,
            sha256=(copy_hash.digest("sha256") or source_hash.digest("sha256") or ""),
            sha512=(copy_hash.digest("sha512") or ""),
            imported_at=utcnow(),
            source_mtime=source_mtime,
            source_ctime=source_ctime,
            source_atime=source_atime,
            import_status=import_status,
            verification_status=verification,
            imported_by=operator,
            description=description,
            tags=tags,
            acquisition_notes=acquisition_notes,
            is_demo=is_demo,
        )
        session.add(evidence)
        session.flush()

        for algorithm in algorithms:
            for source_label, outcome in (("import_source", source_hash), ("import_copy", copy_hash)):
                digest = outcome.digest(algorithm)
                if digest:
                    session.add(
                        EvidenceHash(
                            evidence_id=evidence.id,
                            algorithm=algorithm,
                            digest=digest,
                            source=source_label,
                            computed_at=utcnow(),
                            duration_ms=outcome.duration_ms,
                        )
                    )

        # Store the identification summary as a metadata record so it is
        # searchable and auditable without re-reading the file.
        session.add(
            MetadataRecord(
                evidence_id=evidence.id,
                category="identification",
                key="detected_format",
                value=identification.detected_format,
                source="signature-table",
                note=identification.signature_method,
            )
        )
        session.add(
            MetadataRecord(
                evidence_id=evidence.id,
                category="identification",
                key="extension_mismatch",
                value="yes" if identification.mismatch else "no",
                value_type="boolean",
                source="signature-table",
                note=identification.warning,
            )
        )
        if issue_note:
            session.add(
                MetadataRecord(
                    evidence_id=evidence.id,
                    category="import",
                    key="integrity_issue",
                    value=issue_note,
                    source="import pipeline",
                )
            )
            result.issues.append(ImportIssue(str(candidate.path), issue_note, "warning"))
        if len(result.issues) == issues_before:
            pass

        operator_label = operator or "operator"
        append_custody_event(
            session,
            case_id=case_id,
            evidence_id=evidence.id,
            event_type="Evidence imported",
            description=f"{evidence.evidence_number} · {evidence.original_filename} imported from the source location.",
            operator=operator_label,
            source=str(candidate.path),
            destination=str(stored_path),
            hash_algorithm="sha256",
            hash_value=evidence.sha256,
            notes=issue_note or "File-level copy, not a forensic disk image.",
            is_demo=is_demo,
        )
        append_custody_event(
            session,
            case_id=case_id,
            evidence_id=evidence.id,
            event_type="Initial hash calculated",
            description="SHA-256 calculated on the source and on the stored copy.",
            operator=operator_label,
            hash_algorithm="sha256",
            hash_value=evidence.sha256,
            is_demo=is_demo,
        )
        if verification == "Verified":
            append_custody_event(
                session,
                case_id=case_id,
                evidence_id=evidence.id,
                event_type="Hash verified",
                description="Source and stored copy SHA-256 digests match.",
                operator=operator_label,
                hash_algorithm="sha256",
                hash_value=evidence.sha256,
                is_demo=is_demo,
            )
        append_audit_event(
            session,
            event_type="evidence_imported",
            actor=operator_label,
            case_id=case_id,
            description=(
                f"{evidence.evidence_number} {evidence.original_filename} imported "
                f"({human_size(evidence.size_bytes)}, verification: {verification})."
            ),
            payload={
                "evidence_id": evidence.id,
                "sha256": evidence.sha256,
                "status": import_status,
                "verification": verification,
                "issue": issue_note,
            },
            is_demo=is_demo,
        )
        result.evidence.append(evidence)
        result.source_bytes += source_hash.size
        result.stored_bytes += evidence.size_bytes

    session.flush()
    return result


def _fingerprint(path: Path) -> dict[str, object]:
    stat = path.stat()
    return {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def fingerprint_changed(fingerprint: dict[str, object], path: Path) -> bool:
    try:
        stat = path.stat()
    except OSError:
        return True
    return stat.st_size != fingerprint.get("size") or stat.st_mtime_ns != fingerprint.get("mtime_ns")


def preview_import(paths: Sequence[str | Path], recursive: bool = True) -> dict[str, object]:
    candidates, issues = collect_paths(paths, recursive=recursive)
    extensions: dict[str, int] = {}
    total_size = 0
    symlinks = 0
    unreadable = 0
    for candidate in candidates:
        extensions[candidate.extension or "(none)"] = extensions.get(candidate.extension or "(none)", 0) + 1
        total_size += candidate.size
        symlinks += int(candidate.is_symlink)
        unreadable += int(not candidate.readable)
    return {
        "files": candidates,
        "issues": issues,
        "count": len(candidates),
        "total_size": total_size,
        "extensions": dict(sorted(extensions.items(), key=lambda item: (-item[1], item[0]))),
        "symlinks": symlinks,
        "unreadable": unreadable,
        "unsupported": [c.extension for c in candidates if not c.extension],
    }


def get_evidence(session: Session, evidence_id: str) -> Evidence | None:
    return session.get(Evidence, evidence_id)


def list_evidence(
    session: Session,
    *,
    case_id: str | None = None,
    search: str = "",
    extension: str | None = None,
    verification: str | None = None,
    import_status: str | None = None,
    include_demo: bool = True,
    limit: int = 1000,
    offset: int = 0,
) -> list[Evidence]:
    query = select(Evidence)
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    if search:
        pattern = "%" + search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(
            or_(
                Evidence.original_filename.ilike(pattern, escape="\\"),
                Evidence.evidence_number.ilike(pattern, escape="\\"),
                Evidence.sha256.ilike(pattern, escape="\\"),
                Evidence.source_path.ilike(pattern, escape="\\"),
                Evidence.tags.ilike(pattern, escape="\\"),
                Evidence.detected_format.ilike(pattern, escape="\\"),
            )
        )
    if extension:
        query = query.where(Evidence.extension == extension.lower())
    if verification:
        query = query.where(Evidence.verification_status == verification)
    if import_status:
        query = query.where(Evidence.import_status == import_status)
    if not include_demo:
        query = query.where(Evidence.is_demo.is_(False))
    return list(session.scalars(query.order_by(Evidence.imported_at.desc()).limit(limit).offset(max(0, offset))))


def count_evidence(session: Session, *, case_id: str | None = None, search: str = "", include_demo: bool = True) -> int:
    """Total matching evidence (for DB-level pagination in the UI)."""
    query = select(func.count(Evidence.id))
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    if search:
        pattern = "%" + search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(or_(
            Evidence.original_filename.ilike(pattern, escape="\\"),
            Evidence.evidence_number.ilike(pattern, escape="\\"),
            Evidence.sha256.ilike(pattern, escape="\\"),
        ))
    if not include_demo:
        query = query.where(Evidence.is_demo.is_(False))
    return session.scalar(query) or 0


def evidence_stats(session: Session, include_demo: bool = True) -> dict[str, object]:
    base = select(func.count(Evidence.id))
    if not include_demo:
        base = base.where(Evidence.is_demo.is_(False))
    total = session.scalar(base) or 0
    size = session.scalar(
        select(func.sum(Evidence.size_bytes)).where(*([] if include_demo else [Evidence.is_demo.is_(False)]))
    ) or 0
    by_type = session.execute(
        select(Evidence.extension, func.count(Evidence.id), func.sum(Evidence.size_bytes))
        .where(*([] if include_demo else [Evidence.is_demo.is_(False)]))
        .group_by(Evidence.extension)
    ).all()
    return {
        "total": total,
        "size": size,
        "by_type": [{"extension": row[0] or "(none)", "count": row[1], "size": row[2] or 0} for row in by_type],
    }


def update_evidence(session: Session, evidence_id: str, data: dict, *, operator: str = "") -> Evidence:
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise EvidenceError("Evidence record not found.")
    changed = []
    for field in ("description", "tags", "acquisition_notes"):
        if field in data and data[field] is not None:
            value = str(data[field])[:100_000]
            if getattr(evidence, field) != value:
                setattr(evidence, field, value)
                changed.append(field)
    if changed:
        append_audit_event(
            session,
            event_type="evidence_updated",
            actor=operator,
            case_id=evidence.case_id,
            description=f"{evidence.evidence_number} descriptive fields updated.",
            payload={"evidence_id": evidence.id, "changed_fields": changed},
            is_demo=evidence.is_demo,
        )
    return evidence


def evidence_chain(session: Session, evidence_id: str) -> list[EvidenceHash]:
    return list(
        session.scalars(
            select(EvidenceHash)
            .where(EvidenceHash.evidence_id == evidence_id)
            .order_by(EvidenceHash.computed_at.asc(), EvidenceHash.id.asc())
        )
    )


def evidence_metadata(session: Session, evidence_id: str) -> list[MetadataRecord]:
    return list(
        session.scalars(
            select(MetadataRecord)
            .where(MetadataRecord.evidence_id == evidence_id)
            .order_by(MetadataRecord.category.asc(), MetadataRecord.id.asc())
        )
    )


def delete_evidence_record(
    session: Session,
    evidence_id: str,
    *,
    confirm_filename: str,
    delete_stored_copy: bool = False,
    operator: str = "",
) -> None:
    """Explicit, confirmed removal. Never called implicitly by other modules."""
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise EvidenceError("Evidence record not found.")
    if confirm_filename.strip() != evidence.original_filename:
        raise EvidenceError("Confirmation does not match the evidence filename. Nothing was deleted.")
    stored = Path(evidence.stored_path) if evidence.stored_path else None
    append_audit_event(
        session,
        event_type="evidence_record_deleted",
        actor=operator,
        case_id=evidence.case_id,
        description=f"{evidence.evidence_number} deleted after explicit confirmation.",
        payload={"evidence_id": evidence.id, "delete_stored_copy": delete_stored_copy},
        is_demo=evidence.is_demo,
    )
    append_custody_event(
        session,
        case_id=evidence.case_id,
        evidence_id=None,
        event_type="Evidence record removed",
        description=f"{evidence.evidence_number} ({evidence.original_filename}) record deleted. Stored copy deleted: {delete_stored_copy}.",
        operator=operator,
        is_demo=evidence.is_demo,
    )
    session.delete(evidence)
    session.flush()
    if delete_stored_copy and stored and stored.is_file():
        try:
            stored.unlink()
        except OSError as exc:
            raise EvidenceError(f"Record deleted but the stored copy could not be removed: {exc}") from exc
