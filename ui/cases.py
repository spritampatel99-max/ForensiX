"""Case management UI."""

from __future__ import annotations

import json
from datetime import date

import pandas as pd
import streamlit as st

import config
from core import case_manager
from core.timeutil import human_size, iso_utc
from database import db
from database.models import Case, Evidence
from sqlalchemy import select
from ui.components import common, theme


def _open_case(case_id: str) -> None:
    st.session_state.active_case_id = case_id
    st.session_state.nav_page = "Cases"


def _case_table(rows: list[dict]) -> None:
    if not rows:
        theme.empty_state("No cases match", "Adjust the filters or create a new investigation case.", "◈")
        return
    frame = pd.DataFrame(rows)
    st.dataframe(
        frame,
        use_container_width=True,
        hide_index=True,
        height=min(560, 60 + len(frame) * 32),
        column_config={
            "Demo": st.column_config.TextColumn(width="small"),
            "Evidence": st.column_config.NumberColumn(width="small"),
        },
    )


def render() -> None:
    theme.page_header(
        "Case Management",
        "Create, review and archive investigation cases. Case numbers are never reused.",
        chip="MODULE 02",
    )
    common.render_flash()
    tab_overview, tab_create, tab_workspace = st.tabs(["Case register", "Create case", "Case workspace"])

    with tab_overview:
        filters = st.columns([2.2, 1.1, 1.1, 1])
        search = filters[0].text_input("Search cases", placeholder="Case number, title, investigator, tag")
        status = filters[1].selectbox("Status", ["All"] + config.CASE_STATUSES)
        priority = filters[2].selectbox("Priority", ["All"] + config.CASE_PRIORITIES)
        include_archived = filters[3].toggle("Show archived", value=True)

        with db.session_scope() as session:
            cases = case_manager.list_cases(
                session,
                search=search,
                status=None if status == "All" else status,
                priority=None if priority == "All" else priority,
                include_archived=include_archived,
                include_demo=common.include_demo(),
            )
            rows = []
            for case in cases:
                summary = case_manager.case_summary(session, case.id)
                rows.append(
                    {
                        "Case ID": case.case_number,
                        "Title": case.title,
                        "Status": case.status,
                        "Priority": case.priority,
                        "Investigator": case.investigator or "—",
                        "Evidence": summary["evidence_count"],
                        "Size": human_size(summary["evidence_size"]),
                        "Created (UTC)": case.created_at.strftime("%Y-%m-%d"),
                        "Demo": "DEMO" if case.is_demo else "",
                        "_id": case.id,
                    }
                )
        _case_table(rows)
        if rows:
            options = {f"{row['Case ID']} · {row['Title']}": row["_id"] for row in rows}
            chosen = st.selectbox("Open a case", list(options.keys()), key="open_case_pick")
            if st.button("Open selected case", type="primary"):
                _open_case(options[chosen])
                st.rerun()

    with tab_create:
        st.caption(
            "Create a case record first, then import evidence into it. Case IDs are generated automatically "
            "and use an internal UUID, so case numbers cannot collide with existing records."
        )
        with st.form("create_case_form", clear_on_submit=False):
            col1, col2 = st.columns(2)
            title = col1.text_input("Case title *", max_chars=255)
            investigator = col2.text_input("Investigator name", value=common.operator() if common.operator() != "operator" else "")
            col3, col4 = st.columns(2)
            organization = col3.text_input("Organization")
            reference = col4.text_input("Case reference number")
            col5, col6, col7 = st.columns(3)
            priority_value = col5.selectbox("Priority", config.CASE_PRIORITIES, index=1)
            status_value = col6.selectbox("Status", config.CASE_STATUSES, index=0)
            start_date = col7.date_input("Investigation start", value=date.today())
            tags = st.text_input("Tags (comma separated)")
            description = st.text_area("Case description", height=100)
            notes = st.text_area("Initial notes", height=80)
            submitted = st.form_submit_button("Create case", type="primary")
        if submitted:
            if not title.strip():
                st.error("A case title is required.")
            else:
                try:
                    with db.session_scope() as session:
                        case = case_manager.create_case(
                            session,
                            title=title,
                            description=description,
                            investigator=investigator,
                            organization=organization,
                            reference_number=reference,
                            priority=priority_value,
                            status=status_value,
                            tags=tags,
                            notes=notes,
                            investigation_start=start_date.isoformat(),
                            operator=common.operator(),
                        )
                        st.session_state.active_case_id = case.id
                        new_number = case.case_number
                    common.queue_flash("success", f"Case {new_number} created. It is now the active case.")
                    st.rerun()
                except case_manager.CaseError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Case could not be created: {exc}")

    with tab_workspace:
        case = common.active_case()
        if case is None:
            theme.empty_state("No active case", "Select or create a case to open the workspace.", "◈")
            return

        with db.session_scope() as session:
            summary = case_manager.case_summary(session, case["id"])
            case_row = session.get(Case, case["id"])
            activity = case_manager.case_activity(session, case["id"], limit=20)
            evidence_rows = [
                {
                    "Evidence": item.evidence_number,
                    "Filename": item.original_filename,
                    "Format": item.detected_format,
                    "Size": human_size(item.size_bytes),
                    "Verification": item.verification_status,
                    "Imported": item.imported_at.strftime("%Y-%m-%d %H:%M"),
                }
                for item in session.scalars(
                    select(Evidence).where(Evidence.case_id == case["id"]).order_by(Evidence.evidence_number)
                )
            ]
            detail = {
                "title": case_row.title,
                "description": case_row.description,
                "investigator": case_row.investigator,
                "organization": case_row.organization,
                "reference": case_row.reference_number,
                "priority": case_row.priority,
                "status": case_row.status,
                "tags": case_row.tags,
                "notes": case_row.notes,
                "investigation_start": case_row.investigation_start,
                "created_at": case_row.created_at,
                "is_demo": case_row.is_demo,
            }

        if detail["is_demo"]:
            st.markdown(
                '<div class="fx-disclaimer">DEMONSTRATION CASE — synthetic data for training. Not a real investigation.</div>',
                unsafe_allow_html=True,
            )
        st.markdown(
            f"### {detail['title']} &nbsp; {theme.status_badge(detail['status'])} {theme.status_badge(detail['priority'])}",
            unsafe_allow_html=True,
        )
        cols = st.columns(4)
        with cols[0]:
            theme.kpi("Evidence", summary["evidence_count"], human_size(summary["evidence_size"]))
        with cols[1]:
            theme.kpi("Verified", summary["verified"], f"{summary['mismatched']} mismatch/failed", "green")
        with cols[2]:
            theme.kpi("Timeline events", summary["timeline_count"], f"{summary['notes_count']} notes", "blue")
        with cols[3]:
            theme.kpi("Reports", summary["reports_count"], f"{summary['custody_count']} custody events")

        left, right = st.columns([1.4, 1])
        with left:
            st.markdown("#### Case information")
            st.write(detail["description"] or "_No description recorded._")
            st.caption(
                f"Case number `{case['case_number']}` · Reference {detail['reference'] or '—'} · "
                f"Created {iso_utc(detail['created_at'])} UTC"
            )
            st.caption(
                f"Investigator {detail['investigator'] or '—'} · Organization {detail['organization'] or '—'} · "
                f"Tags {detail['tags'] or '—'}"
            )
            if detail["notes"]:
                st.markdown("**Case notes**")
                st.write(detail["notes"])

            st.markdown("#### Evidence in this case")
            if evidence_rows:
                st.dataframe(pd.DataFrame(evidence_rows), use_container_width=True, hide_index=True)
            else:
                st.info("No evidence has been imported yet. Open Evidence Manager to import files.")

        with right:
            st.markdown("#### Case activity")
            if activity:
                for event in activity:
                    st.markdown(
                        f"<div class='fx-meta'>{event.created_at.strftime('%Y-%m-%d %H:%M:%S')} UTC · "
                        f"<strong>{event.event_type.replace('_', ' ')}</strong><br>{event.description}</div>",
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No activity recorded yet.")

        with st.expander("Edit case details"):
            with st.form("edit_case_form"):
                new_title = st.text_input("Title", value=detail["title"])
                c1, c2 = st.columns(2)
                new_investigator = c1.text_input("Investigator", value=detail["investigator"])
                new_organization = c2.text_input("Organization", value=detail["organization"])
                c3, c4 = st.columns(2)
                new_reference = c3.text_input("Reference number", value=detail["reference"])
                new_tags = c4.text_input("Tags", value=detail["tags"])
                c5, c6, c7 = st.columns(3)
                new_priority = c5.selectbox("Priority", config.CASE_PRIORITIES, index=config.CASE_PRIORITIES.index(detail["priority"]) if detail["priority"] in config.CASE_PRIORITIES else 1)
                new_status = c6.selectbox("Status", config.CASE_STATUSES, index=config.CASE_STATUSES.index(detail["status"]) if detail["status"] in config.CASE_STATUSES else 0)
                new_start = c7.date_input(
                    "Investigation start",
                    value=detail["investigation_start"].date() if detail["investigation_start"] else date.today(),
                )
                new_description = st.text_area("Description", value=detail["description"], height=90)
                new_notes = st.text_area("Case notes", value=detail["notes"], height=70)
                saved = st.form_submit_button("Save changes", type="primary")
            if saved:
                try:
                    with db.session_scope() as session:
                        case_manager.update_case(
                            session,
                            case["id"],
                            {
                                "title": new_title,
                                "investigator": new_investigator,
                                "organization": new_organization,
                                "reference_number": new_reference,
                                "tags": new_tags,
                                "priority": new_priority,
                                "status": new_status,
                                "investigation_start": new_start.isoformat(),
                                "description": new_description,
                                "notes": new_notes,
                            },
                            operator=common.operator(),
                        )
                    common.queue_flash("success", "Case details saved.")
                    st.rerun()
                except case_manager.CaseError as exc:
                    st.error(str(exc))

        actions = st.columns(3)
        with actions[0]:
            with db.session_scope() as session:
                export_payload = case_manager.export_case_dict(session, case["id"])
            st.download_button(
                "Export case JSON",
                data=json.dumps(export_payload, indent=2, ensure_ascii=False),
                file_name=f"{case['case_number']}_case.json",
                mime="application/json",
                use_container_width=True,
            )
        with actions[1]:
            if st.button("Archive case", use_container_width=True, disabled=detail["status"] == "Archived"):
                with db.session_scope() as session:
                    case_manager.archive_case(session, case["id"], operator=common.operator())
                common.queue_flash("success", "Case archived. Records and evidence remain stored.")
                st.rerun()
        with actions[2]:
            st.caption("Deleting a case is separate from deleting evidence files and requires explicit confirmation.")

        with st.expander("Delete case permanently (dangerous)"):
            st.warning(
                "Deleting a case record is irreversible. Evidence copies are NOT deleted unless you explicitly "
                "request it. Archived cases are usually the correct choice."
            )
            confirm_text = st.text_input("Type the case number to confirm", key="delete_case_confirm")
            delete_files = st.checkbox("Also delete stored evidence copies from the vault", value=False)
            if st.button("Delete case permanently", type="secondary"):
                try:
                    with db.session_scope() as session:
                        case_manager.delete_case(
                            session,
                            case["id"],
                            confirm_case_number=confirm_text,
                            delete_evidence_files=delete_files,
                            operator=common.operator(),
                        )
                    st.session_state.active_case_id = None
                    common.queue_flash("warning", "Case deleted. The action was written to the audit log.")
                    st.rerun()
                except case_manager.CaseError as exc:
                    st.error(str(exc))
