"""Timeline Explorer UI."""
from __future__ import annotations
import pandas as pd
import plotly.express as px
import streamlit as st
from core import timeline_engine
from core.timeutil import parse_timestamp
from database import db
from ui.components import common, theme

def render() -> None:
    theme.page_header("Timeline Explorer", "Normalized UTC timeline with preserved original values and uncertainty", chip="MODULE 07")
    case = common.require_case()
    tz = common.display_timezone()
    with db.session_scope() as session:
        categories = timeline_engine.timeline_categories(session, case["id"])
        ev_options = common.evidence_options(case["id"])
    c1,c2,c3,c4 = st.columns(4)
    search = c1.text_input("Search timeline")
    category = c2.selectbox("Category", ["All"]+categories)
    newest = c3.toggle("Reverse chronological", value=False)
    evidence_filter = c4.selectbox("Evidence", ["All"]+[f"{e['evidence_number']} · {e['filename']}" for e in ev_options])
    d1,d2 = st.columns(2)
    date_from = d1.date_input("From date", value=None)
    date_to = d2.date_input("To date", value=None)
    ev_id=None
    if evidence_filter!="All":
        for e in ev_options:
            if f"{e['evidence_number']} · {e['filename']}"==evidence_filter: ev_id=e["id"]
    with db.session_scope() as session:
        events = timeline_engine.list_events(session, case_id=case["id"], evidence_id=ev_id, category=None if category=="All" else category, search=search, newest_first=newest, include_demo=common.include_demo(), date_from=(parse_timestamp(date_from.isoformat())[0] if date_from else None), date_to=(parse_timestamp(date_to.isoformat())[0] if date_to else None))
        rows = timeline_engine.events_to_rows(events, tz)
    if not rows:
        theme.empty_state("No timeline events", "Run metadata extraction or add an analyst event below.", "◷")
    else:
        df=pd.DataFrame(rows)
        st.metric("Events shown", len(df))
        # Plotly timeline scatter
        plot_df=df.copy()
        plot_df["ts"]=pd.to_datetime(plot_df["timestamp_utc"])
        fig=px.scatter(plot_df, x="ts", y="category", color="confidence", hover_data=["description","original_timestamp","source"], height=340, title="Events by category over time")
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#b9cede"))
        fig.update_traces(marker=dict(size=9, opacity=0.85))
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(df[["timestamp_utc","display_time","original_timestamp","timestamp_quality","category","description","source","confidence","evidence_id"]], use_container_width=True, hide_index=True, height=420)
        ex1,ex2=st.columns(2)
        with db.session_scope() as session:
            ev_list=timeline_engine.list_events(session, case_id=case["id"], evidence_id=ev_id, category=None if category=="All" else category, search=search, include_demo=common.include_demo())
        ex1.download_button("Export timeline CSV", data=timeline_engine.export_csv(ev_list).encode("utf-8-sig"), file_name="timeline.csv", mime="text/csv", use_container_width=True)
        ex2.download_button("Export timeline JSON", data=timeline_engine.export_json(ev_list, tz), file_name="timeline.json", mime="application/json", use_container_width=True)
        st.markdown("#### Grouped by day")
        for day, day_events in timeline_engine.group_by_day(ev_list).items():
            with st.expander(f"{day} ({len(day_events)})"):
                for e in day_events:
                    st.write(f"- **{e.normalized_utc} UTC** [{e.timestamp_quality}] {e.description} — *{e.timestamp_source} / {e.confidence}*")
    st.divider()
    st.markdown("#### Add analyst event")
    with st.form("add_timeline"):
        desc=st.text_area("Description")
        ts=st.text_input("Timestamp (ISO 8601, e.g. 2026-03-14T09:26:53Z or with offset)", value="2026-03-14T09:26:53Z")
        cat=st.text_input("Category", value="Analyst")
        notes=st.text_input("Analyst notes")
        if st.form_submit_button("Add event", type="primary"):
            parsed,quality=parse_timestamp(ts)
            if parsed is None:
                st.error(f"Could not parse timestamp ({quality}). No event was created — ForensiX never invents dates.")
            else:
                with db.session_scope() as session:
                    timeline_engine.add_event(session, case_id=case["id"], description=desc, original_timestamp=ts, timestamp_source="Analyst", extraction_method="Manual analyst entry", category=cat, confidence="High", analyst_notes=notes, quality=quality, normalized_utc=parsed)
                st.success("Event added."); st.rerun()
