"""Duplicate Detection UI."""
from __future__ import annotations
import streamlit as st
from core.duplicate_detector import export_duplicates_csv, export_duplicates_json, find_duplicates, group_summary
from core.timeutil import human_size
from database import db
from ui.components import common, theme

def render() -> None:
    theme.page_header("Duplicate Detection", "Groups of identical SHA-256 content — never auto-deleted", chip="MODULE 08")
    st.caption("Identical SHA-256 means identical byte sequences. It does not prove identical provenance. ForensiX never deletes duplicates automatically.")
    case = common.require_case()
    scope = st.radio("Scope", ["This case only", "All cases"], horizontal=True)
    case_id = case["id"] if scope=="This case only" else None
    with db.session_scope() as session:
        groups = find_duplicates(session, case_id=case_id, include_demo=common.include_demo())
    if not groups:
        theme.empty_state("No duplicates found", "No two evidence items share the same SHA-256 in this scope.", "⧉")
        return
    total_wasted=sum(g.wasted_bytes for g in groups)
    st.metric("Duplicate groups", len(groups), f"{human_size(total_wasted)} of redundant copies")
    for i,g in enumerate(groups,1):
        with st.expander(f"Group {i}: {human_size(g.size_bytes)} × {g.count} copies — {g.sha256[:16]}…"):
            theme.hash_block("SHA-256", g.sha256)
            for item in g.items:
                st.write(f"- **{item.evidence_number}** {item.original_filename} — source: `{item.source_path}`")
    c1,c2=st.columns(2)
    c1.download_button("Export duplicates CSV", data=export_duplicates_csv(groups).encode("utf-8-sig"), file_name="duplicates.csv", mime="text/csv", use_container_width=True)
    c2.download_button("Export duplicates JSON", data=export_duplicates_json(groups), file_name="duplicates.json", mime="application/json", use_container_width=True)
