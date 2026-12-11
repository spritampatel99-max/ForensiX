"""About ForensiX."""
from __future__ import annotations
import streamlit as st
import config
from ui.components import common, theme

def render() -> None:
    theme.page_header("About ForensiX", "Local-first digital forensics investigation toolkit", chip="ABOUT")
    st.markdown(f"""
<div class="fx-panel">
<h3>ForensiX v{config.VERSION}</h3>
<p><b>Digital Forensics Investigation Toolkit</b> — a professional, local-first platform for organizing,
preserving, investigating and reporting digital evidence on Windows.</p>
<p class="fx-meta">Release {config.RELEASE_DATE} · Python 3.12+ · Streamlit · SQLite · binds to {config.HOST}:{config.PORT} by default</p>
</div>
""", unsafe_allow_html=True)
    cols=st.columns(2)
    with cols[0]:
        st.markdown("### What it does")
        st.write("- Case & evidence vault management with SHA-256/SHA-512 integrity\n- Signature-based file identification (not extension-only)\n- Image / PDF / Office / Email / ZIP / SQLite / text metadata\n- UTC timeline, duplicate detection, hash-chained custody\n- Analyst notes separated from automated observations\n- PDF / HTML / JSON / CSV + hash-manifest reports")
    with cols[1]:
        st.markdown("### Important limits")
        st.write("- File-level copying is **not** forensic disk imaging\n- Hash match = identical bytes, not proven origin/authenticity\n- Metadata & headers are self-reported and can be forged\n- Local SQLite hash chain is tamper-evident, not tamper-proof\n- **Not certified, not court-approved** — read docs/FORENSIC_METHODOLOGY.md")
    theme.disclaimer(config.DISCLAIMER)
    st.markdown("### Documentation")
    st.write("See `README.md` and `docs/` — USER_GUIDE, ARCHITECTURE, FORENSIC_METHODOLOGY, SECURITY, DATABASE_SCHEMA, TESTING, ROADMAP.")
    st.caption("No telemetry. No cloud uploads. Evidence stays on this machine unless you explicitly export it.")
