"""Evidence import, inventory, integrity and safe viewing UI."""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st
from sqlalchemy import select

import config
from analyzers.email_analyzer import extract_attachment, parse_email
from analyzers.sqlite_analyzer import list_tables, table_preview
from core import evidence_manager
from core.audit_logger import append_custody_event
from core.file_identifier import identify_file
from core.hash_engine import hash_file
from core.integrity_checker import verify_evidence
from core.metadata_engine import analyze_evidence, grouped_metadata
from core.timeutil import format_in_timezone, human_size, iso_utc
from database import db
from database.models import CustodyEvent, Evidence, EvidenceHash
from ui.components import common, theme

MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp"}
TEXT_EXTENSIONS = {".txt", ".log", ".md", ".csv", ".tsv", ".json", ".xml", ".ini", ".cfg", ".yaml", ".yml", ".html", ".htm"}


def _save_uploaded_files(files) -> list[Path]:
    directory = config.EXTRACTED_DIR / "uploads" / uuid.uuid4().hex
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for uploaded in files:
        safe_name = evidence_manager.sanitize_filename(uploaded.name, "upload.bin")
        target = directory / safe_name
        counter = 1
        while target.exists():
            target = directory / f"{Path(safe_name).stem}_{counter}{Path(safe_name).suffix}"
            counter += 1
        with target.open("wb") as handle:
            for chunk in iter(lambda: uploaded.read(1024 * 1024), b""):
                handle.write(chunk)
        paths.append(target)
    return paths


def _import_with_progress(case_id: str, paths: list[Path], acquisition_note: str) -> None:
    progress = st.progress(0, text="Preparing import…")
    status = st.empty()

    def progress_cb(index: int, total: int, filename: str) -> None:
        progress.progress(min(1.0, index / max(total, 1)), text=f"Importing {index}/{total}: {filename}")

    try:
        with db.session_scope() as session:
            result = evidence_manager.import_files(
                session,
                case_id=case_id,
                paths=paths,
                operator=common.operator(),
                acquisition_notes=acquisition_note,
                progress_cb=progress_cb,
            )
        progress.progress(1.0, text="Import complete")
        if result.cancelled:
            st.warning("Import was cancelled. Files already imported remain in the vault.")
        st.success(
            f"Imported {result.imported_count} file(s) · {human_size(result.stored_bytes)} copied. "
            "Each original source was left unchanged."
        )
        if result.issues:
            with st.expander(f"Import issues ({len(result.issues)})", expanded=True):
                for issue in result.issues:
                    st.warning(f"{Path(issue.path).name}: {issue.error}")
        rows = [
            {
                "Evidence": item.evidence_number,
                "Filename": item.original_filename,
                "Size": human_size(item.size_bytes),
                "SHA-256": item.sha256,
                "Verification": item.verification_status,
                "Status": item.import_status,
            }
            for item in result.evidence
        ]
        if rows:
            st.dataframe(pd.DataFrame(rows), width='stretch', hide_index=True)
        st.session_state.pending_import = None
        st.session_state.last_imported_ids = [item.id for item in result.evidence]
    except Exception as exc:
        progress.empty()
        st.error(f"Import failed: {exc}")
        st.caption("Technical details were written to storage/logs/forensix.log. No source file was modified.")


def _import_tab(case: dict) -> None:
    st.caption(
        "Evidence is copied into the case vault through a partial file, hashed before and after copying, "
        "and recorded with a hash-chained custody event. This is a file-level copy, not a forensic disk image."
    )
    method = st.radio(
        "Import method",
        ["Local path (recommended)", "Browser upload"],
        horizontal=True,
        help="Local paths preserve the real source location. Browser uploads are copied to a temporary holding folder first.",
    )

    if method == "Local path (recommended)":
        col1, col2 = st.columns(2)
        folder = col1.text_input("Folder path", placeholder=r"C:\Evidence\CaseFolder")
        files_text = col2.text_area(
            "Individual files (one full path per line)", height=92, placeholder=r"C:\Evidence\file.pdf"
        )
        recursive = st.toggle("Include subfolders", value=True)
        paths = [line.strip().strip('"') for line in files_text.splitlines() if line.strip()]
        if folder.strip():
            paths.append(folder.strip().strip('"'))
        if st.button("Preview import", type="primary"):
            if not paths:
                st.error("Enter a folder path or at least one file path.")
            else:
                with st.spinner("Scanning the selected locations (read-only)…"):
                    preview = evidence_manager.preview_import(paths, recursive=recursive)
                st.session_state.pending_import = {
                    "kind": "paths",
                    "paths": paths,
                    "recursive": recursive,
                    "preview": {
                        "count": preview["count"],
                        "total_size": preview["total_size"],
                        "extensions": preview["extensions"],
                        "symlinks": preview["symlinks"],
                        "unreadable": preview["unreadable"],
                        "issues": [(issue.path, issue.error) for issue in preview["issues"]],
                    },
                }
                st.rerun()

    else:
        uploads = st.file_uploader(
            "Select files to copy into the evidence vault", accept_multiple_files=True
        )
        st.caption(
            "Uploaded files are written to a managed holding folder before import. The original browser-side "
            "source path is not available to the application."
        )
        if uploads and st.button("Preview uploaded files", type="primary"):
            saved = _save_uploaded_files(uploads)
            preview = evidence_manager.preview_import(saved, recursive=False)
            st.session_state.pending_import = {
                "kind": "uploads",
                "paths": [str(path) for path in saved],
                "recursive": False,
                "preview": {
                    "count": preview["count"],
                    "total_size": preview["total_size"],
                    "extensions": preview["extensions"],
                    "symlinks": preview["symlinks"],
                    "unreadable": preview["unreadable"],
                    "issues": [(issue.path, issue.error) for issue in preview["issues"]],
                },
            }
            st.rerun()

    pending = st.session_state.get("pending_import")
    if pending:
        preview = pending["preview"]
        st.divider()
        st.markdown("#### Confirmation")
        cols = st.columns(4)
        cols[0].metric("Files", preview["count"])
        cols[1].metric("Total size", human_size(preview["total_size"]))
        cols[2].metric("Unreadable", preview["unreadable"])
        cols[3].metric("Symlinks skipped", preview["symlinks"])
        if preview["extensions"]:
            st.markdown(
                "**Detected types:** "
                + ", ".join(f"`{ext}` × {count}" for ext, count in preview["extensions"].items())
            )
        if preview["issues"]:
            with st.expander("Scan warnings"):
                for path, error in preview["issues"]:
                    st.warning(f"{Path(path).name}: {error}")
        if preview["count"] == 0:
            st.error("No importable regular files were found. Nothing will be copied.")
        confirmed = st.checkbox(
            "I confirm these files are authorised evidence and that original sources will only be read.",
            key="confirm_import",
        )
        note = st.text_input(
            "Acquisition note (recorded with every imported item)",
            value="File-level import. Source files were opened read-only.",
        )
        col_a, col_b = st.columns([1, 1])
        if col_a.button("Cancel import", width='stretch'):
            st.session_state.pending_import = None
            st.rerun()
        if col_b.button(
            "Import evidence",
            type="primary",
            disabled=not confirmed or preview["count"] == 0,
            width='stretch',
        ):
            _import_with_progress(case["id"], [Path(path) for path in pending["paths"]], note)


def _inventory_tab(case: dict) -> None:
    filters = st.columns([2, 1.2, 1.2])
    search = filters[0].text_input("Search evidence", placeholder="Filename, evidence number, SHA-256, path, tag")
    verification = filters[1].selectbox("Verification", ["All"] + config.VERIFICATION_STATUSES)
    extension_filter = ["All"]
    page_cols = st.columns([1, 1, 2])
    page_size = page_cols[0].selectbox("Page size", [25, 50, 100, 500], index=2, key="inv_page_size")
    page_no = page_cols[1].number_input("Page", min_value=1, value=1, step=1, key="inv_page")
    with db.session_scope() as session:
        total_items = evidence_manager.count_evidence(
            session, case_id=case["id"], search=search, include_demo=common.include_demo()
        )
        items = evidence_manager.list_evidence(
            session,
            case_id=case["id"],
            search=search,
            verification=None if verification == "All" else verification,
            include_demo=common.include_demo(),
            limit=int(page_size),
            offset=int((page_no - 1) * page_size),
        )
    page_cols[2].caption(
        f"Showing DB page {int(page_no)} ({int(page_size)} per page) · {total_items} matching item(s) total "
        "(extension filter applies within the page)."
    )
    extensions = sorted({item.extension or "(none)" for item in items})
    if extensions:
        extension_filter = st.selectbox("Extension", ["All"] + extensions, key="evidence_extension_filter")
        if extension_filter != "All":
            items = [item for item in items if (item.extension or "(none)") == extension_filter]

    if not items:
        theme.empty_state("No evidence in this case", "Use the Import tab to add files to the evidence vault.", "⬇")
        return

    rows = [
        {
            "Evidence": item.evidence_number,
            "Filename": item.original_filename,
            "Format": item.detected_format,
            "Size": human_size(item.size_bytes),
            "SHA-256": item.sha256[:16] + "…",
            "Verification": item.verification_status,
            "Imported (UTC)": item.imported_at.strftime("%Y-%m-%d %H:%M"),
            "Demo": "DEMO" if item.is_demo else "",
        }
        for item in items
    ]
    st.dataframe(pd.DataFrame(rows), width='stretch', hide_index=True, height=min(520, 60 + len(rows) * 33))
    st.caption(f"{len(items)} evidence item(s). Open an item in the Evidence detail tab for metadata and actions.")

    labels = {
        f"{item.evidence_number} · {item.original_filename}": item.id for item in items
    }
    chosen = st.selectbox("Open evidence item", list(labels.keys()), key="inventory_open")
    col1, col2, col3, col4 = st.columns(4)
    if col1.button("Open detail", width='stretch'):
        st.session_state.selected_evidence_id = labels[chosen]
        st.session_state.evidence_detail_hint = "Open the Evidence detail tab."
        st.toast("Evidence selected. Use the Evidence detail tab.")
    if col2.button("Re-verify selected", width='stretch'):
        _verify_ids([labels[chosen]])
    if col3.button("Analyze selected", width='stretch'):
        _analyze_ids([labels[chosen]])
    if col4.button("Verify whole case", width='stretch'):
        _verify_ids([item.id for item in items])

    st.divider()
    st.markdown("##### Case-wide analysis")
    st.caption("Extraction is read-only and replaces previous tool-generated metadata for each item.")
    bg_cols = st.columns(2)
    if bg_cols[0].button("Run metadata extraction for all evidence in this case", type="primary", width='stretch'):
        _analyze_ids([item.id for item in items])
    if bg_cols[1].button("Run in background (this page)", width='stretch'):
        from core.job_runner import submit_analysis

        handle = submit_analysis([item.id for item in items], operator=common.operator())
        st.session_state.background_job_id = handle.job_id
        st.success(f"Background analysis job {handle.job_id[:8]} queued. Track/cancel it in Settings → Background jobs.")
        st.rerun()


def _verify_ids(ids: list[str]) -> None:
    progress = st.progress(0.0, text="Verifying evidence…")
    results = []
    try:
        with db.session_scope() as session:
            for index, evidence_id in enumerate(ids, start=1):
                progress.progress(index / len(ids), text=f"Verifying {index}/{len(ids)}…")
                results.append(verify_evidence(session, evidence_id, operator=common.operator()))
        progress.progress(1.0, text="Verification complete")
        for result in results:
            if result.ok:
                st.success(f"{result.evidence_number} verified in {result.duration_ms} ms.")
            else:
                st.error(f"{result.evidence_number}: {result.status} — {result.error}")
        st.rerun()
    except Exception as exc:
        progress.empty()
        st.error(f"Verification failed: {exc}")


def _analyze_ids(ids: list[str]) -> None:
    progress = st.progress(0.0, text="Extracting metadata…")
    summaries = []
    try:
        with db.session_scope() as session:
            for index, evidence_id in enumerate(ids, start=1):
                progress.progress(index / len(ids), text=f"Analyzing {index}/{len(ids)}…")
                summaries.append(analyze_evidence(session, evidence_id, operator=common.operator()))
        progress.progress(1.0, text="Analysis complete")
        successes = sum(1 for item in summaries if item.get("ok"))
        st.success(f"Analysis finished for {successes}/{len(summaries)} evidence item(s).")
        errors = [error for item in summaries for error in item.get("errors", [])]
        if errors:
            with st.expander("Analysis errors", expanded=True):
                for error in errors:
                    st.error(error)
        st.rerun()
    except Exception as exc:
        progress.empty()
        st.error(f"Analysis failed: {exc}")


def _evidence_record(evidence_id: str) -> dict | None:
    with db.session_scope() as session:
        evidence = session.get(Evidence, evidence_id)
        if evidence is None:
            return None
        metadata = grouped_metadata(session, evidence_id)
        hashes = list(
            session.scalars(
                select(EvidenceHash).where(EvidenceHash.evidence_id == evidence_id).order_by(EvidenceHash.computed_at)
            )
        )
        custody = list(
            session.scalars(
                select(CustodyEvent).where(CustodyEvent.evidence_id == evidence_id).order_by(CustodyEvent.id)
            )
        )
        return {
            "id": evidence.id,
            "case_id": evidence.case_id,
            "number": evidence.evidence_number,
            "filename": evidence.original_filename,
            "stored_path": evidence.stored_path,
            "source_path": evidence.source_path,
            "extension": evidence.extension,
            "detected_format": evidence.detected_format,
            "mime": evidence.mime_type,
            "size": evidence.size_bytes,
            "sha256": evidence.sha256,
            "sha512": evidence.sha512,
            "imported_at": evidence.imported_at,
            "import_status": evidence.import_status,
            "verification": evidence.verification_status,
            "imported_by": evidence.imported_by,
            "description": evidence.description,
            "tags": evidence.tags,
            "acquisition_notes": evidence.acquisition_notes,
            "source_mtime": evidence.source_mtime,
            "source_ctime": evidence.source_ctime,
            "source_atime": evidence.source_atime,
            "is_demo": evidence.is_demo,
            "metadata": {
                category: [
                    {"Key": record.key, "Value": record.value, "Source": record.source, "Note": record.note}
                    for record in records
                ]
                for category, records in metadata.items()
            },
            "hashes": [
                {
                    "Algorithm": row.algorithm,
                    "Source": row.source,
                    "Digest": row.digest,
                    "Computed (UTC)": iso_utc(row.computed_at),
                    "Duration": f"{row.duration_ms} ms",
                    "Notes": row.notes,
                }
                for row in hashes
            ],
            "custody": [
                {
                    "When (UTC)": row.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),
                    "Event": row.event_type,
                    "Description": row.description,
                    "Operator": row.operator,
                    "Hash": (row.hash_value or "")[:20],
                }
                for row in custody
            ],
        }


def _detail_tab(case: dict) -> None:
    evidence_id = st.session_state.get("selected_evidence_id")
    if evidence_id is None:
        evidence_id = common.select_evidence(case["id"], key="detail_evidence_select")
        if evidence_id:
            st.session_state.selected_evidence_id = evidence_id
    else:
        with db.session_scope() as session:
            if session.get(Evidence, evidence_id) is None or session.get(Evidence, evidence_id).case_id != case["id"]:
                evidence_id = common.select_evidence(case["id"], key="detail_evidence_select")
                st.session_state.selected_evidence_id = evidence_id
    if not evidence_id:
        return
    record = _evidence_record(evidence_id)
    if record is None:
        st.error("Evidence record not found.")
        return

    st.markdown(
        f"### {record['number']} · {record['filename']} &nbsp; {theme.verification_badge(record['verification'])}",
        unsafe_allow_html=True,
    )
    if record["is_demo"]:
        st.markdown('<span class="fx-badge amber">DEMONSTRATION EVIDENCE</span>', unsafe_allow_html=True)
    cols = st.columns(4)
    cols[0].metric("Size", human_size(record["size"]))
    cols[1].metric("Detected format", record["detected_format"][:24])
    cols[2].metric("Import status", record["import_status"])
    cols[3].metric("Evidence ID", record["number"])

    theme.hash_block("SHA-256", record["sha256"])
    if record["sha512"]:
        theme.hash_block("SHA-512", record["sha512"])

    info_left, info_right = st.columns(2)
    with info_left:
        st.markdown("**Source and import**")
        st.write(f"Source path: `{record['source_path']}`")
        st.write(f"Stored copy: `{record['stored_path']}`")
        st.write(f"Imported: {iso_utc(record['imported_at'])} UTC by {record['imported_by'] or '—'}")
        st.write(f"MIME: {record['mime']} · Extension: `{record['extension'] or '(none)'}`")
    with info_right:
        st.markdown("**Source filesystem timestamps (as recorded)**")
        st.write(f"Modified: {record['source_mtime'] or 'unavailable'}")
        st.write(f"Created/status-change: {record['source_ctime'] or 'unavailable'}")
        st.write(f"Accessed: {record['source_atime'] or 'unavailable'}")
        st.caption("Timestamp semantics differ across operating systems and filesystems.")

    actions = st.columns(5)
    if actions[0].button("Re-verify integrity", width='stretch'):
        _verify_ids([record["id"]])
    if actions[1].button("Run / refresh analysis", width='stretch'):
        _analyze_ids([record["id"]])
    if actions[2].button("Open safe viewer", width='stretch'):
        st.session_state.selected_evidence_id = record["id"]
        st.session_state.nav_page = "Evidence Manager"
        st.toast("Use the Safe viewer tab.")
    with actions[3]:
        st.download_button(
            "Download metadata JSON",
            data=json.dumps(record["metadata"], indent=2, ensure_ascii=False),
            file_name=f"{record['number']}_metadata.json",
            mime="application/json",
            width='stretch',
        )
    with actions[4]:
        if st.button("Prepare evidence copy", width='stretch', disabled=record["size"] > MAX_DOWNLOAD_BYTES):
            st.session_state.evidence_download_id = record["id"]
            st.toast("Evidence copy prepared below (audit event recorded after download is initiated).")

    if st.session_state.get("evidence_download_id") == record["id"]:
        try:
            data = Path(record["stored_path"]).read_bytes()
            st.download_button(
                f"Download {record['filename']} ({human_size(record['size'])})",
                data=data,
                file_name=record["filename"],
                mime=record["mime"] or "application/octet-stream",
            )
            st.caption(
                "Evidence exports should be recorded manually in the Chain of Custody module if you "
                "share this copy outside the vault."
            )
        except OSError as exc:
            st.error(f"Stored copy could not be read: {exc}")

    if record["description"] or record["tags"] or record["acquisition_notes"]:
        st.markdown("**Analyst description / acquisition notes**")
        if record["description"]:
            st.write(record["description"])
        if record["tags"]:
            st.write(f"Tags: {record['tags']}")
        if record["acquisition_notes"]:
            st.caption(record["acquisition_notes"])

    with st.expander("Encrypt a copy (AES-GCM vault derivative)"):
        st.caption(
            "Creates a new encrypted derivative beside the vault copy using a password you supply "
            "(never stored). The original/vault copy is never encrypted in place. Decryption re-verifies SHA-256."
        )
        pw = st.text_input("Encryption password (min 12 characters)", type="password", key="vault_pw")
        if st.button("Encrypt stored copy", key="encrypt_evidence"):
            try:
                from core.vault_crypto import VaultCryptoError, decrypt_file, encrypt_file

                enc_path = Path(config.EXTRACTED_DIR) / case["id"] / f"{record['number']}_{record['filename']}.fxenc"
                encrypt_file(record["stored_path"], enc_path, pw)
                probe = Path(config.EXTRACTED_DIR) / case["id"] / f"{record['number']}_decrypt_probe.bin"
                decrypt_file(enc_path, probe, pw)
                probe_hash = hash_file(probe, ("sha256",)).digest("sha256")
                probe.unlink(missing_ok=True)
                if probe_hash == record["sha256"]:
                    st.success(f"Encrypted copy verified (decrypt → SHA-256 match): {enc_path.name}")
                else:
                    st.error("Round-trip verification FAILED — do not rely on the encrypted copy.")
            except VaultCryptoError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Encryption failed: {exc}")

    with st.expander("Edit description, tags and acquisition notes"):
        with st.form("evidence_edit_form"):
            description = st.text_area("Description", value=record["description"], height=70)
            tags = st.text_input("Tags", value=record["tags"])
            notes = st.text_area("Acquisition notes", value=record["acquisition_notes"], height=70)
            if st.form_submit_button("Save evidence details", type="primary"):
                with db.session_scope() as session:
                    evidence_manager.update_evidence(
                        session,
                        record["id"],
                        {"description": description, "tags": tags, "acquisition_notes": notes},
                        operator=common.operator(),
                    )
                common.queue_flash("success", "Evidence details updated.")
                st.rerun()

    st.markdown("#### Extracted metadata")
    if record["metadata"]:
        categories = list(record["metadata"].keys())
        tabs = st.tabs([category.replace("_", " ").title() for category in categories])
        for tab, category in zip(tabs, categories):
            with tab:
                st.dataframe(
                    pd.DataFrame(record["metadata"][category]),
                    width='stretch',
                    hide_index=True,
                    height=min(420, 70 + len(record["metadata"][category]) * 34),
                )
    else:
        st.info("No metadata extracted yet. Use “Run / refresh analysis”.")

    st.markdown("#### Hash history")
    if record["hashes"]:
        st.dataframe(pd.DataFrame(record["hashes"]), width='stretch', hide_index=True)
    else:
        st.caption("No hash history recorded.")

    st.markdown("#### Custody events for this item")
    if record["custody"]:
        st.dataframe(pd.DataFrame(record["custody"]), width='stretch', hide_index=True)
    else:
        st.caption("No custody events recorded for this item.")

    with st.expander("Delete this evidence record (dangerous)"):
        st.warning(
            "Deleting evidence removes the database record. The stored copy is only removed if you tick the box. "
            "This does not undo any imported analysis."
        )
        confirm = st.text_input("Type the exact filename to confirm", key="delete_evidence_confirm")
        remove_copy = st.checkbox("Also delete the stored vault copy", value=False)
        if st.button("Delete evidence permanently", type="secondary"):
            try:
                with db.session_scope() as session:
                    evidence_manager.delete_evidence_record(
                        session,
                        record["id"],
                        confirm_filename=confirm,
                        delete_stored_copy=remove_copy,
                        operator=common.operator(),
                    )
                st.session_state.selected_evidence_id = None
                common.queue_flash("warning", "Evidence record deleted. The action was audited.")
                st.rerun()
            except evidence_manager.EvidenceError as exc:
                st.error(str(exc))


def _pdf_preview(stored_path: Path) -> None:
    try:
        import fitz

        document = fitz.open(str(stored_path))
        if document.needs_pass:
            st.warning("This PDF is encrypted. No preview can be rendered without a password.")
            document.close()
            return
        pages = min(3, document.page_count)
        for index in range(pages):
            page = document.load_page(index)
            pixmap = page.get_pixmap(dpi=110)
            st.image(pixmap.tobytes("png"), caption=f"Page {index + 1} of {document.page_count}", width='stretch')
        document.close()
        st.caption("Preview rendered read-only from the vault copy. PDF actions and scripts were not executed.")
    except Exception as exc:
        st.error(f"PDF preview unavailable: {exc}")


def _safe_viewer(case: dict) -> None:
    evidence_id = common.select_evidence(case["id"], key="viewer_evidence_select")
    if not evidence_id:
        return
    record = _evidence_record(evidence_id)
    if record is None:
        return
    path = Path(record["stored_path"])
    if not path.is_file():
        st.error("Stored evidence copy is missing from the vault. Re-import or restore it before viewing.")
        return

    st.markdown(f"#### Viewing {record['number']} · {record['filename']}")
    st.caption(
        f"{human_size(record['size'])} · detected as {record['detected_format']} · previews are read-only and never execute content."
    )
    if not path.exists():
        return
    extension = (record["extension"] or "").lower()
    if record["size"] > config.MAX_IMAGE_PREVIEW_BYTES and extension in IMAGE_EXTENSIONS:
        st.warning("This image exceeds the preview size limit. Increase the documented limit only if you understand the risk.")
        return

    if extension in IMAGE_EXTENSIONS:
        try:
            st.image(str(path), width='stretch')
            st.caption("Image decoded for display only; original file was not modified.")
        except Exception as exc:
            st.error(f"Image could not be decoded: {exc}")
    elif extension == ".pdf":
        _pdf_preview(path)
    elif extension == ".eml":
        output = parse_email(path)
        st.markdown("##### Email headers (safe text)")
        fields = [field for field in output.fields if field.source == "RFC 5322 header"]
        if fields:
            st.dataframe(
                pd.DataFrame([{"Header": field.key, "Value": field.value} for field in fields]),
                width='stretch',
                hide_index=True,
            )
        for warning in output.warnings:
            st.warning(warning)
        if output.attachments:
            st.markdown("##### Attachments (not extracted)")
            for attachment in output.attachments:
                st.write(
                    f"**{attachment['filename']}** · {attachment['content_type']} · {attachment['size']} bytes"
                )
                if st.button(f"Extract attachment {attachment['index']} as derivative evidence", key=f"extract_{attachment['index']}"):
                    _extract_attachment_as_evidence(case, record, path, int(attachment["index"]))
        else:
            st.caption("No attachments listed.")
    elif extension == ".zip":
        from analyzers.archive_analyzer import analyze_archive

        output = analyze_archive(path)
        for error in output.errors:
            st.error(error)
        for warning in output.warnings:
            st.warning(warning)
        if output.entries:
            st.dataframe(pd.DataFrame(output.entries), width='stretch', hide_index=True)
        else:
            st.caption("No archive entries were listed.")
    elif extension in {".sqlite", ".sqlite3", ".db", ".db3"}:
        try:
            tables = list_tables(path)
            if not tables:
                st.info("No user tables found.")
            else:
                chosen = st.selectbox("Table", tables, key="viewer_sqlite_table")
                preview = table_preview(path, chosen)
                st.dataframe(
                    pd.DataFrame(preview["rows"], columns=preview["columns"]),
                    width='stretch',
                    hide_index=True,
                )
                st.caption("Read-only preview with LIMIT. Arbitrary SQL is not accepted.")
        except Exception as exc:
            st.error(f"SQLite preview failed: {exc}")
    elif extension in TEXT_EXTENSIONS:
        try:
            from analyzers.text_analyzer import read_text_safe

            if record["size"] > config.MAX_PREVIEW_BYTES:
                st.warning("Large text file: only the first part is shown.")
            text, encoding, truncated = read_text_safe(path)
            st.caption(f"Encoding detected: {encoding}. Rendered as escaped text — never as active HTML.")
            if extension in {".csv", ".tsv"}:
                try:
                    frame = pd.read_csv(path, nrows=500, sep=None, engine="python")
                    st.dataframe(frame, width='stretch')
                except Exception:
                    st.code(text[:100000], language=None)
            elif extension == ".json":
                try:
                    parsed = json.loads(text)
                    st.json(parsed)
                except json.JSONDecodeError:
                    st.code(text[:200000], language=None)
            else:
                st.code(text[:200000], language=None)
            if truncated:
                st.caption("Preview truncated at the configured size limit.")
        except Exception as exc:
            st.error(f"Text preview failed: {exc}")
    else:
        identification = identify_file(path)
        st.info(
            "No safe preview renderer is available for this format. Use the File Analysis module for "
            "signature identification and the metadata explorer for extracted fields."
        )
        st.write(f"Detected format: **{identification.detected_format}** · MIME: {identification.mime_type}")
        if identification.signature_hex:
            st.code(identification.signature_hex, language=None)


def _extract_attachment_as_evidence(case: dict, record: dict, eml_path: Path, index: int) -> None:
    try:
        destination = config.EXTRACTED_DIR / case["id"] / f"attachments_{record['number']}"
        filename, target = extract_attachment(eml_path, index, destination)
        with db.session_scope() as session:
            result = evidence_manager.import_files(
                session,
                case_id=case["id"],
                paths=[target],
                operator=common.operator(),
                description=f"Derivative extracted from {record['number']} attachment {index}.",
                tags="derivative, email-attachment",
                acquisition_notes="Explicitly extracted by the analyst from the source EML. Not the original attachment file.",
            )
            if result.evidence:
                derivative = result.evidence[0]
                append_custody_event(
                    session,
                    case_id=case["id"],
                    evidence_id=derivative.id,
                    event_type="Derivative file generated",
                    description=f"Attachment {filename} extracted from {record['number']}.",
                    operator=common.operator(),
                    source=record["stored_path"],
                    destination=str(target),
                    hash_algorithm="sha256",
                    hash_value=derivative.sha256,
                    notes="Derivative evidence; source EML remains unchanged.",
                )
        if result.evidence:
            st.success(f"Created derivative evidence {result.evidence[0].evidence_number} · {filename}")
            st.rerun()
        else:
            st.error("Attachment could not be imported.")
    except Exception as exc:
        st.error(f"Attachment extraction failed: {exc}")


def render() -> None:
    theme.page_header(
        "Evidence Manager",
        "Import, preserve, verify and inspect evidence in the managed vault",
        chip="MODULE 03",
    )
    common.render_flash()
    case = common.require_case()
    if case.get("is_demo"):
        st.markdown(
            '<div class="fx-disclaimer">Active case is DEMONSTRATION DATA. All imported items remain labelled.</div>',
            unsafe_allow_html=True,
        )
    tabs = st.tabs(["Import evidence", "Inventory", "Evidence detail", "Safe viewer"])
    with tabs[0]:
        _import_tab(case)
    with tabs[1]:
        _inventory_tab(case)
    with tabs[2]:
        _detail_tab(case)
    with tabs[3]:
        _safe_viewer(case)
