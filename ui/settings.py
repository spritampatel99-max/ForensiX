"""Settings UI."""
from __future__ import annotations
from pathlib import Path
import streamlit as st
import config
from core.audit_logger import verify_audit_chain, verify_custody_chain
from core.timeutil import human_size
from database import db
from ui.components import common, theme

TIMEZONES=["UTC","Asia/Kolkata","Asia/Dubai","Europe/London","Europe/Berlin","America/New_York","America/Los_Angeles","Asia/Tokyo","Australia/Sydney"]

def _dir_size(p: Path) -> int:
    total=0
    if p.exists():
        for f in p.rglob("*"):
            try:
                if f.is_file(): total+=f.stat().st_size
            except OSError: pass
    return total

def render() -> None:
    theme.page_header("Settings", "Local configuration, backups and demonstration data", chip="SETTINGS")
    settings=db.all_settings() if common.db_ready() else {}
    st.markdown("#### Operator & display")
    with st.form("settings_form"):
        operator=st.text_input("Default investigator / operator name", value=common.operator() if common.operator()!="operator" else settings.get("default_investigator",""))
        org=st.text_input("Organization", value=settings.get("organization",""))
        tz_current=settings.get("display_timezone","UTC")
        tz=st.selectbox("Display timezone", TIMEZONES, index=TIMEZONES.index(tz_current) if tz_current in TIMEZONES else 0, help="Stored timestamps stay in UTC; this only changes display.")
        include_demo=st.checkbox("Include demonstration data in counts and lists", value=bool(st.session_state.get("include_demo", True)))
        if st.form_submit_button("Save settings", type="primary"):
            db.set_setting("default_investigator", operator)
            db.set_setting("organization", org)
            db.set_setting("display_timezone", tz)
            st.session_state.operator=operator or "operator"
            st.session_state.display_timezone=tz
            st.session_state.include_demo=include_demo
            st.success("Settings saved locally."); st.rerun()
    st.markdown("#### Storage")
    cols=st.columns(3)
    cols[0].metric("Database", human_size(config.DB_PATH.stat().st_size if config.DB_PATH.exists() else 0), str(config.DB_PATH))
    cols[1].metric("Evidence vault", human_size(_dir_size(config.EVIDENCE_DIR)+_dir_size(config.CASES_DIR)))
    cols[2].metric("Reports", human_size(_dir_size(config.REPORTS_DIR)))
    st.caption(f"Storage root: `{config.STORAGE_DIR}` · Server bind: {config.HOST}:{config.PORT}")
    if config.HOST not in ("127.0.0.1","localhost","::1"):
        st.error("SECURITY WARNING: server is not bound to localhost only. Do not expose evidence files on a network without explicit controls.")
    st.markdown("#### Database backup")
    st.caption(f"Last backup: {settings.get('last_backup_at') or 'never'}")
    if st.button("Back up database now", type="primary"):
        try:
            target=db.backup_database()
            st.success(f"Backup created: {target}"); st.rerun()
        except Exception as exc:
            st.error(f"Backup failed: {exc}")
    backups=sorted((config.STORAGE_DIR/"backups").glob("*.db")) if (config.STORAGE_DIR/"backups").exists() else []
    for b in backups[-5:]:
        st.caption(f"- {b.name} ({human_size(b.stat().st_size)})")
    st.markdown("#### Integrity of internal logs")
    with db.session_scope() as session:
        audit_ok=verify_audit_chain(session); cust_ok=verify_custody_chain(session)
    if audit_ok.valid: st.success(f"Audit hash chain verified ({audit_ok.checked} events).")
    else: st.error("Audit chain FAILED: "+" | ".join(audit_ok.errors[:5]))
    if cust_ok.valid: st.success(f"Custody hash chain verified ({cust_ok.checked} events).")
    else: st.error("Custody chain FAILED: "+" | ".join(cust_ok.errors[:5]))
    st.markdown("#### Audit anchor (store this file outside ForensiX)")
    st.caption("A signed snapshot of the current audit/custody head hashes. Anchoring it externally makes later database tampering detectable.")
    try:
        from core.audit_logger import imprint_custody_chain
        from core.signing import build_anchor, key_fingerprint
        from sqlalchemy import select as _sel
        from database.models import AuditEvent as _AE
        with db.session_scope() as session:
            _last = session.scalars(_sel(_AE).order_by(_AE.id.desc()).limit(1)).first()
            heads = {"custody_head_hash": imprint_custody_chain(session) or "(none)",
                     "audit_head_hash": (_last.event_hash if _last else "(none)")}
        anchor = build_anchor(heads, note=f"Anchored from Settings by {common.operator()}")
        st.caption(f"Local signing key fingerprint: {key_fingerprint()} · custody head: {heads['custody_head_hash'][:16]}…")
        st.download_button("Download signed audit anchor JSON", data=__import__("json").dumps(anchor, indent=2), file_name="forensix_audit_anchor.json", mime="application/json", width='stretch')
    except Exception as exc:
        st.warning(f"Anchor unavailable: {exc}")
    st.markdown("#### Background jobs")
    try:
        from core.job_runner import cancel as _cancel_job, recent_jobs
        jobs = recent_jobs(15)
        if not jobs:
            st.caption("No background jobs yet. Use 'Run in background' in Evidence Manager → Inventory.")
        for job in jobs:
            prog = job.get("progress") or {}
            label = f"{job['type']} · {job['status']} · {job['id'][:8]}"
            if prog.get("total"):
                label += f" · {prog.get('done', 0)}/{prog.get('total')}"
            st.write(f"- **{label}**" + (f" — {job['error'][:160]}" if job.get("error") else ""))
            if job["status"] in ("queued", "running"):
                if st.button("Cancel job", key=f"cancel_{job['id']}"):
                    _cancel_job(job["id"]); st.info("Cancellation requested (checked between items)."); st.rerun()
        if st.button("Refresh job status"):
            st.rerun()
    except Exception as exc:
        st.caption(f"Job list unavailable: {exc}")
    st.divider()
    st.markdown("#### Demonstration data")
    st.caption("Generate a fully labelled synthetic case, or remove only demonstration data. Real cases are never touched by reset.")
    c1,c2=st.columns(2)
    if c1.button("Generate / refresh demo dataset", width='stretch'):
        with st.spinner("Generating synthetic demonstration evidence…"):
            from scripts.generate_demo_data import generate_demo_dataset
            num=generate_demo_dataset(operator=common.operator())
        st.success(f"Demonstration case {num} ready in Cases."); st.rerun()
    if c2.button("Remove all demonstration data", width='stretch'):
        with st.spinner("Removing demonstration records…"):
            from scripts.generate_demo_data import reset_demo_data
            n=reset_demo_data()
        st.session_state.active_case_id=None
        st.warning(f"Removed {n} demonstration case(s). Real investigations were not affected."); st.rerun()
