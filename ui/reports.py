"""Reports & Exports UI."""
from __future__ import annotations
from pathlib import Path
import pandas as pd
import streamlit as st
import config
from core.timeutil import human_size
from database import db
from reports.export_service import ReportError, generate_report, list_reports
from reports.html_generator import render_html
from reports.report_builder import build_report_data
from ui.components import common, theme

def render() -> None:
    theme.page_header("Reports & Exports", "Professional forensic reports with facts separated from interpretations", chip="MODULE 11")
    theme.disclaimer(config.DISCLAIMER)
    case = common.require_case()
    with db.session_scope() as session:
        items = common.evidence_options(case["id"])
    labels={f"{e['evidence_number']} · {e['filename']}":e["id"] for e in items}
    tab_gen, tab_list = st.tabs(["Generate report", "Generated reports"])
    with tab_gen:
        scope_type=st.selectbox("Report scope", ["full_case","selected_evidence","metadata_only","timeline_only","custody_only","manifest_only"])
        selected=[]
        if scope_type=="selected_evidence" and labels:
            chosen=st.multiselect("Evidence items", list(labels.keys()), default=list(labels.keys()))
            selected=[labels[c] for c in chosen]
        scope_text=st.text_area("Investigation scope", placeholder="Describe what was examined and authorised limits…")
        objectives=st.text_area("Objectives")
        conclusion=st.text_area("Analyst conclusion (interpretation, not auto-generated)")
        fmt=st.selectbox("Format", ["pdf","html","json","csv"], help="CSV exports a ZIP bundle of separate CSV files + manifest.")
        c1,c2=st.columns(2)
        if c1.button("Preview report structure", use_container_width=True):
            kwargs=dict(evidence_ids=selected if scope_type=="selected_evidence" else None, include_metadata=scope_type not in ("timeline_only","custody_only","manifest_only"), include_timeline=scope_type not in ("metadata_only","custody_only","manifest_only"), include_custody=scope_type not in ("metadata_only","timeline_only","manifest_only"), include_notes=scope_type in ("full_case","selected_evidence"), include_duplicates=scope_type in ("full_case","selected_evidence"), include_manifest=True, scope_text=scope_text, objectives_text=objectives, conclusion_text=conclusion, analyst_name=common.operator(), timezone_name=common.display_timezone(), generated_by=common.operator())
            with db.session_scope() as session:
                data=build_report_data(session, case["id"], **kwargs)
            st.session_state.report_preview=data
            st.info(f"Preview: {len(data['evidence'])} evidence, {len(data['timeline'])} timeline events, {len(data['custody'])} custody events, {sum(len(v) for v in data['notes'].values())} notes. Custody valid: {data['custody_verification']['valid']}")
            html=render_html(data)
            st.components.v1.html(html, height=700, scrolling=True)
        if c2.button("Generate report", type="primary", use_container_width=True):
            kwargs=dict(evidence_ids=selected if scope_type=="selected_evidence" else None, include_metadata=scope_type not in ("timeline_only","custody_only","manifest_only"), include_timeline=scope_type not in ("metadata_only","custody_only","manifest_only"), include_custody=scope_type not in ("metadata_only","timeline_only","manifest_only"), include_notes=scope_type in ("full_case","selected_evidence"), include_duplicates=scope_type in ("full_case","selected_evidence"), include_manifest=True, scope_text=scope_text, objectives_text=objectives, conclusion_text=conclusion, analyst_name=common.operator(), timezone_name=common.display_timezone(), generated_by=common.operator())
            try:
                with st.spinner(f"Generating {fmt.upper()} report…"):
                    with db.session_scope() as session:
                        result=generate_report(session, case["id"], file_format=fmt, report_type=scope_type, **kwargs)
                path=Path(result["path"])
                st.success(f"Report generated: {path.name} ({human_size(result['size_bytes'])}) SHA-256 {result['sha256'][:16]}…")
                if path.exists() and path.stat().st_size < 25*1024*1024:
                    st.download_button("Download report", data=path.read_bytes(), file_name=path.name, use_container_width=True)
                if result.get("manifest"):
                    try:
                        txt=Path(result["manifest"]["text_path"]); js=Path(result["manifest"]["json_path"])
                        cc1,cc2=st.columns(2)
                        cc1.download_button("Download SHA-256 manifest (.txt)", data=txt.read_bytes(), file_name=txt.name)
                        cc2.download_button("Download manifest JSON", data=js.read_bytes(), file_name=js.name)
                    except Exception:
                        pass
                st.caption(f"Stored under: {path.parent}")
            except ReportError as exc:
                st.error(str(exc))
            except Exception as exc:
                st.error(f"Report generation failed: {exc}")
    with tab_list:
        with db.session_scope() as session:
            reports=list_reports(session, case_id=case["id"], include_demo=common.include_demo())
        if not reports:
            theme.empty_state("No reports yet", "Generate a report in the tab on the left.", "▤")
        else:
            rows=[{"Reference":r.id[:8],"Type":r.report_type,"Format":r.file_format,"Size":human_size(r.size_bytes),"Generated (UTC)":r.generated_at.strftime("%Y-%m-%d %H:%M:%S"),"By":r.generated_by,"SHA-256":r.sha256[:16]+"…","Demo":"DEMO" if r.is_demo else ""} for r in reports]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            for r in reports:
                p=Path(r.path)
                if p.exists() and p.stat().st_size<25*1024*1024:
                    st.download_button(f"Download {p.name}", data=p.read_bytes(), file_name=p.name, key=f"dl_{r.id}")
                elif not p.exists():
                    st.caption(f"{p.name} — file missing on disk (record kept)")
