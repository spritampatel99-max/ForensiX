"""Investigation Notes UI."""
from __future__ import annotations
import streamlit as st
from core import notes_manager
from database import db
from ui.components import common, theme

def render() -> None:
    theme.page_header("Investigation Notes", "Analyst-authored observations, kept separate from automated facts", chip="MODULE 10")
    st.caption("Distinguish Observations / Technical Findings (evidence-supported) from Hypotheses and Conclusions (interpretation).")
    case = common.require_case()
    tab_list, tab_new = st.tabs(["Notes", "New note"])
    ev_options = common.evidence_options(case["id"])
    with tab_new:
        with st.form("new_note"):
            title=st.text_input("Title *")
            cat=st.selectbox("Category / type", notes_manager.NOTE_CATEGORIES)
            author=st.text_input("Author", value=common.operator())
            desc=st.text_area("Description", height=140)
            tags=st.text_input("Tags")
            refs=st.text_input("Supporting references (evidence numbers, hashes, sections)")
            evid=st.selectbox("Related evidence", ["(case-level)"]+[f"{e['evidence_number']} · {e['filename']}" for e in ev_options])
            include=st.checkbox("Include in reports", value=True)
            if st.form_submit_button("Save note", type="primary"):
                eid=None
                if evid!="(case-level)":
                    for e in ev_options:
                        if f"{e['evidence_number']} · {e['filename']}"==evid: eid=e["id"]
                try:
                    with db.session_scope() as session:
                        notes_manager.create_note(session, case_id=case["id"], title=title, description=desc, author=author, category=cat, tags=tags, references=refs, evidence_id=eid, include_in_report=include)
                    st.success("Note saved."); st.rerun()
                except notes_manager.NoteError as exc:
                    st.error(str(exc))
    with tab_list:
        c1,c2=st.columns(2)
        search=c1.text_input("Search notes")
        fcat=c2.selectbox("Category", ["All"]+notes_manager.NOTE_CATEGORIES)
        with db.session_scope() as session:
            notes=notes_manager.list_notes(session, case_id=case["id"], category=None if fcat=="All" else fcat, search=search, include_demo=common.include_demo())
        if not notes:
            theme.empty_state("No notes", "Create your first analyst note.", "✍")
        for note in notes:
            tone={"Observation":"blue","Technical Finding":"green","Hypothesis":"amber","Conclusion":"green","Limitation":"amber","Question":"gray","Analyst Comment":"gray"}.get(note.category,"gray")
            with st.expander(f"{note.title}  [{note.category}]"):
                st.markdown(f"{theme.badge(note.category,tone)} <span class='fx-meta'>{note.author or 'unattributed'} · {note.created_at} UTC · {'in report' if note.include_in_report else 'excluded from reports'}</span>", unsafe_allow_html=True)
                st.write(note.description)
                if note.tags: st.caption(f"Tags: {note.tags}")
                if note.references: st.caption(f"References: {note.references}")
                if note.evidence_id: st.caption(f"Evidence ID: {note.evidence_id}")
                with db.session_scope() as session:
                    revs=notes_manager.revisions_for(session, note.id)
                if revs:
                    st.caption(f"Edit history: {len(revs)} revision(s)")
                    for r in revs: st.caption(f"- {r.edited_at} by {r.edited_by or '—'}: {r.title}")
                with st.form(f"edit_note_{note.id}"):
                    ntitle=st.text_input("Title", value=note.title)
                    ncat=st.selectbox("Category", notes_manager.NOTE_CATEGORIES, index=notes_manager.NOTE_CATEGORIES.index(note.category) if note.category in notes_manager.NOTE_CATEGORIES else 0)
                    ndesc=st.text_area("Description", value=note.description, height=100)
                    ninclude=st.checkbox("Include in reports", value=note.include_in_report)
                    saved=st.form_submit_button("Save changes")
                    deleted=st.form_submit_button("Delete note")
                if saved:
                    with db.session_scope() as session:
                        notes_manager.update_note(session, note.id, data={"title":ntitle,"category":ncat,"description":ndesc,"include_in_report":ninclude}, editor=common.operator())
                    st.success("Note updated (previous version kept in history)."); st.rerun()
                if deleted:
                    with db.session_scope() as session:
                        notes_manager.delete_note(session, note.id, operator=common.operator())
                    st.warning("Note deleted."); st.rerun()
