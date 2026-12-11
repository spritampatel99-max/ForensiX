"""Chain of Custody UI."""
from __future__ import annotations
import pandas as pd
import streamlit as st
from core.chain_of_custody import custody_event_types, export_custody_csv, export_custody_json, list_custody_events, verify_case_chain
from core.audit_logger import append_custody_event
from database import db
from ui.components import common, theme

def render() -> None:
    theme.page_header("Chain of Custody", "Hash-chained handling record — tamper-evident, not tamper-proof", chip="MODULE 09")
    theme.disclaimer("A hash-chained log helps detect modification of stored events, but a local SQLite database is not tamper-proof and this is not legal proof. If verification fails, it is shown clearly below.")
    case = common.require_case()
    with db.session_scope() as session:
        types = custody_event_types(session, case["id"])
        verification = verify_case_chain(session, case["id"])
    c1,c2,c3=st.columns(3)
    ftype=c1.selectbox("Event type", ["All"]+types)
    newest=c2.toggle("Newest first", value=True)
    ev_options=common.evidence_options(case["id"])
    fev=c3.selectbox("Evidence", ["All"]+[f"{e['evidence_number']} · {e['filename']}" for e in ev_options])
    ev_id=None
    if fev!="All":
        for e in ev_options:
            if f"{e['evidence_number']} · {e['filename']}"==fev: ev_id=e["id"]
    if verification.valid:
        st.success(f"Custody hash chain verified: {verification.checked} events checked, 0 errors.")
    else:
        st.error("Custody chain verification FAILED: " + " | ".join(verification.errors[:10]))
    with db.session_scope() as session:
        events=list_custody_events(session, case_id=case["id"], evidence_id=ev_id, event_type=None if ftype=="All" else ftype, newest_first=newest, include_demo=common.include_demo())
    if not events:
        theme.empty_state("No custody events", "Events are created automatically on import, hashing and analysis.", "⛓")
    else:
        rows=[{"#":e.id,"When (UTC)":e.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),"Event":e.event_type,"Description":e.description,"Operator":e.operator,"Evidence":e.evidence_id or "—","Hash":(e.hash_value or "")[:16],"Event hash":(e.event_hash or "")[:16]+"…"} for e in events]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True, height=440)
        ex1,ex2=st.columns(2)
        ex1.download_button("Export custody CSV", data=export_custody_csv(events).encode("utf-8-sig"), file_name="chain_of_custody.csv", mime="text/csv", use_container_width=True)
        with db.session_scope() as session:
            js=export_custody_json(session, events, case_id=case["id"])
        ex2.download_button("Export custody JSON", data=js, file_name="chain_of_custody.json", mime="application/json", use_container_width=True)
    st.divider()
    st.markdown("#### Record a manual custody event (e.g. transfer)")
    with st.form("manual_custody"):
        etype=st.selectbox("Event type", ["Evidence transferred","Evidence accessed for analysis","Evidence exported","Evidence status updated","Analyst note"])
        desc=st.text_area("Description")
        evid_label=st.selectbox("Related evidence (optional)", ["(case-level)"]+[f"{e['evidence_number']} · {e['filename']}" for e in ev_options])
        dest=st.text_input("Destination / recipient")
        if st.form_submit_button("Record event", type="primary"):
            eid=None
            if evid_label!="(case-level)":
                for e in ev_options:
                    if f"{e['evidence_number']} · {e['filename']}"==evid_label: eid=e["id"]
            with db.session_scope() as session:
                append_custody_event(session, case_id=case["id"], evidence_id=eid, event_type=etype, description=desc, operator=common.operator(), destination=dest)
            st.success("Custody event recorded and hash-chained."); st.rerun()
