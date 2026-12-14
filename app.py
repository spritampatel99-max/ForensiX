"""ForensiX Streamlit entry point."""
from __future__ import annotations
import streamlit as st

import config
from core.applog import setup_logging
from database import db
from ui.components import common, theme

PAGES = [
    ("Dashboard", "▦"),
    ("Cases", "◈"),
    ("Evidence Manager", "⛁"),
    ("Hashing Laboratory", "#"),
    ("File Analysis", "⌕"),
    ("Metadata Explorer", "▤"),
    ("Timeline Explorer", "◷"),
    ("Duplicate Detection", "⧉"),
    ("Chain of Custody", "⛓"),
    ("Investigation Notes", "✍"),
    ("Reports & Exports", "▣"),
    ("Search", "⌕"),
    ("AI Help (NVIDIA)", "✦"),
    ("Settings", "⚙"),
    ("About ForensiX", "ℹ"),
]

def main() -> None:
    st.set_page_config(page_title="ForensiX — Digital Forensics Toolkit", page_icon="🔍", layout="wide", initial_sidebar_state="expanded")
    setup_logging()
    config.load_dotenv()
    theme.apply_theme()
    common.init_state()
    if not common.db_ready():
        st.stop()
    common.render_flash()

    with st.sidebar:
        st.markdown(
            '<div class="fx-brand"><div class="mark">FX</div><div><div class="name">FORENSIX</div>'
            '<div class="sub">Digital Forensics Toolkit</div></div></div>',
            unsafe_allow_html=True,
        )
        labels = [f"{icon}  {name}" for name, icon in PAGES]
        names = [name for name, _ in PAGES]
        # Deep-link support: ?page=Cases preselects a module (also used for screenshots/docs).
        try:
            qp = str(st.query_params.get("page", "") or "")
        except Exception:
            qp = ""
        if qp in names:
            st.session_state.nav_page = qp
        current = st.session_state.get("nav_page", "Dashboard")
        idx = names.index(current) if current in names else 0
        chosen = st.radio("Navigation", labels, index=idx, key="nav_radio", label_visibility="collapsed")
        st.session_state.nav_page = names[labels.index(chosen)]
        st.divider()
        common.case_selector_sidebar()
        st.divider()
        st.text_input("Operator", key="operator", help="Recorded on custody/audit events")
        st.toggle("Include demonstration data", key="include_demo")
        st.caption(f"v{config.VERSION} · {config.HOST}:{config.PORT}")
        st.caption("Local-first · no telemetry · evidence never leaves this machine unless you export it.")

    # Website-style hero strip (visible on every page, brand-consistent).
    st.markdown(
        '<div class="fx-hero"><div><div class="t">Evidence locker console</div>'
        '<div class="s">Cases · vault evidence · hash-chained custody — all on this device.</div></div>'
        '<div><span class="fx-chip">LOCAL-FIRST</span> <span class="fx-chip">SHA-256 VAULT</span> '
        '<span class="fx-chip">CHAIN OF CUSTODY</span></div></div>',
        unsafe_allow_html=True,
    )

    page = st.session_state.nav_page
    # Lazy imports keep startup fast and isolate module errors.
    if page == "Dashboard":
        from ui import dashboard; dashboard.render()
    elif page == "Cases":
        from ui import cases; cases.render()
    elif page == "Evidence Manager":
        from ui import evidence; evidence.render()
    elif page == "Hashing Laboratory":
        from ui import hashing; hashing.render()
    elif page == "File Analysis":
        from ui import file_analysis; file_analysis.render()
    elif page == "Metadata Explorer":
        from ui import metadata; metadata.render()
    elif page == "Timeline Explorer":
        from ui import timeline; timeline.render()
    elif page == "Duplicate Detection":
        from ui import duplicates; duplicates.render()
    elif page == "Chain of Custody":
        from ui import custody; custody.render()
    elif page == "Investigation Notes":
        from ui import notes; notes.render()
    elif page == "Reports & Exports":
        from ui import reports; reports.render()
    elif page == "Search":
        from ui import search; search.render()
    elif page == "AI Help (NVIDIA)":
        from ui import ai_assistant; ai_assistant.render()
    elif page == "Settings":
        from ui import settings; settings.render()
    elif page == "About ForensiX":
        from ui import about; about.render()

if __name__ == "__main__":
    main()
