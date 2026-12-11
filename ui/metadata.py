"""Metadata Explorer UI."""
from __future__ import annotations
import json
import pandas as pd
import streamlit as st
from core.metadata_engine import analyze_evidence, grouped_metadata
from core.timeutil import human_size
from database import db
from database.models import Evidence
from ui.components import common, theme

def render() -> None:
    theme.page_header("Metadata Explorer", "Unified read-only metadata from specialized analyzers", chip="MODULE 06")
    st.caption("Extracted fields always show their source. Missing EXIF/metadata is reported honestly — nothing is invented.")
    case = common.require_case()
    evidence_id = common.select_evidence(case["id"], key="meta_select")
    if not evidence_id:
        return
    with db.session_scope() as session:
        evidence = session.get(Evidence, evidence_id)
        title = f"{evidence.evidence_number} · {evidence.original_filename}" if evidence else ""
        grouped = grouped_metadata(session, evidence_id) if evidence else {}
    st.markdown(f"### {title}")
    cols = st.columns(2)
    if cols[0].button("Run / refresh analysis", type="primary", use_container_width=True):
        with st.spinner("Extracting metadata (read-only)…"):
            with db.session_scope() as session:
                summary = analyze_evidence(session, evidence_id, operator=common.operator())
        if summary.get("ok"):
            st.success(f"Extracted {summary['fields']} fields, {summary['timeline_events']} timeline events. Analyzers: {', '.join(summary['analyzers']) or 'general only'}")
        else:
            st.error("Analysis finished with errors: " + "; ".join(summary.get("errors", [])))
        st.rerun()
    # Build flat export
    flat=[]
    for cat, records in grouped.items():
        for r in records:
            flat.append({"Category":cat,"Field":r.key,"Value":r.value,"Source":r.source,"Note":r.note})
    if flat:
        cols[1].download_button("Export metadata JSON", data=json.dumps(grouped_metadata_json(grouped), indent=2, ensure_ascii=False), file_name="metadata.json", mime="application/json", use_container_width=True)
        cols[1].download_button("Export metadata CSV", data=pd.DataFrame(flat).to_csv(index=False).encode("utf-8-sig"), file_name="metadata.csv", mime="text/csv")
        # GPS warning
        if any("gps" in r.key.lower() or "latitude" in r.key.lower() for recs in grouped.values() for r in recs):
            st.warning("GPS location metadata is present. Review before including it in an exported report.")
        for cat, records in grouped.items():
            with st.expander(f"{cat.replace('_',' ').title()} ({len(records)})", expanded=(cat in ("general","image","pdf"))):
                st.dataframe(pd.DataFrame([{"Field":r.key,"Value":r.value,"Source":r.source,"Note":r.note} for r in records]), use_container_width=True, hide_index=True)
    else:
        theme.empty_state("No metadata yet", "Run analysis to extract metadata from the stored copy.", "⌕")

def grouped_metadata_json(grouped):
    return {cat:[{"key":r.key,"value":r.value,"source":r.source,"note":r.note} for r in recs] for cat,recs in grouped.items()}
