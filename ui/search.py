"""Search UI."""
from __future__ import annotations
import streamlit as st
from core.search_engine import search_all
from database import db
from ui.components import common, theme

def render() -> None:
    theme.page_header("Search & Filtering", "Search cases, evidence, metadata, notes and timeline", chip="MODULE 13")
    case=common.active_case()
    scope=st.radio("Scope", ["All cases","Active case only"], horizontal=True)
    case_id=case["id"] if scope=="Active case only" and case else None
    if scope=="Active case only" and not case:
        st.warning("Select an active case in the sidebar first."); return
    q=st.text_input("Search term (at least 2 characters)", placeholder="filename, SHA-256, tag, author, metadata value…")
    if len(q.strip())>=2:
        with db.session_scope() as session:
            results=search_all(session, q, case_id=case_id, include_demo=common.include_demo())
        st.metric("Hits", results.total, str(results.counts))
        if not results.hits:
            theme.empty_state("No hits found", "Try a broader term or check spelling.", "⌕")
        for hit in results.hits:
            st.markdown(f"**[{hit.category}]** {hit.identifier} — {hit.title}")
            if hit.subtitle: st.caption(hit.subtitle)
            if hit.detail: st.caption(hit.detail[:300])
            st.divider()
    else:
        st.info("Type at least 2 characters. Search uses indexed database fields and does not load evidence files into memory.")
