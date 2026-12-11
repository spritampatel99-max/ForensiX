"""Shared Streamlit state, case selection and feedback helpers."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st
from sqlalchemy import select

import config
from database import db
from database.models import Case, Evidence


def init_state() -> None:
    defaults = {
        "active_case_id": None,
        "display_timezone": "UTC",
        "operator": "operator",
        "include_demo": True,
        "nav_page": "Dashboard",
        "flash": [],
        "pending_import": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value
    try:
        settings = db.all_settings()
        st.session_state.display_timezone = settings.get("display_timezone") or "UTC"
        st.session_state.operator = settings.get("default_investigator") or "operator"
    except Exception:
        # Database may not exist yet on the very first run.
        pass


def queue_flash(kind: str, message: str) -> None:
    st.session_state.flash.append((kind, message))


def render_flash() -> None:
    remaining = []
    for kind, message in st.session_state.flash:
        if kind == "success":
            st.success(message)
        elif kind == "warning":
            st.warning(message)
        elif kind == "error":
            st.error(message)
        else:
            st.info(message)
    st.session_state.flash = remaining


def operator() -> str:
    return (st.session_state.get("operator") or "operator").strip()[:255]


def display_timezone() -> str:
    return st.session_state.get("display_timezone") or "UTC"


def include_demo() -> bool:
    return bool(st.session_state.get("include_demo", True))


def case_options() -> list[dict[str, Any]]:
    with db.session_scope() as session:
        query = select(Case).order_by(Case.status.asc(), Case.created_at.desc())
        if not include_demo():
            query = query.where(Case.is_demo.is_(False))
        return [
            {
                "id": case.id,
                "case_number": case.case_number,
                "title": case.title,
                "status": case.status,
                "is_demo": case.is_demo,
            }
            for case in session.scalars(query)
        ]


def active_case() -> dict[str, Any] | None:
    case_id = st.session_state.get("active_case_id")
    if not case_id:
        return None
    with db.session_scope() as session:
        case = session.get(Case, case_id)
        if case is None:
            st.session_state.active_case_id = None
            return None
        return {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status,
            "priority": case.priority,
            "investigator": case.investigator,
            "organization": case.organization,
            "is_demo": case.is_demo,
            "created_at": case.created_at,
            "description": case.description,
        }


def require_case() -> dict[str, Any]:
    case = active_case()
    if case is None:
        st.warning("Select an investigation case in the sidebar to use this module.")
        st.stop()
    return case


def case_selector_sidebar() -> None:
    options = case_options()
    labels = ["— Select a case —"] + [
        f"{item['case_number']} · {item['title'][:44]}" + (" [DEMO]" if item["is_demo"] else "")
        for item in options
    ]
    current_id = st.session_state.get("active_case_id")
    index = 0
    if current_id:
        for position, item in enumerate(options, start=1):
            if item["id"] == current_id:
                index = position
                break
    chosen = st.selectbox("Active case", labels, index=index, key="case_picker")
    if chosen == labels[0]:
        st.session_state.active_case_id = None
    else:
        selected_index = labels.index(chosen) - 1
        st.session_state.active_case_id = options[selected_index]["id"]
        case = options[selected_index]
        tone = "amber" if case["is_demo"] else "blue"
        st.markdown(
            f'<div class="fx-meta" style="margin-top:-6px"><span class="fx-badge {tone}">'
            f'{html.escape(case["status"])}</span> {html.escape(case["case_number"])}</div>',
            unsafe_allow_html=True,
        )


def evidence_options(case_id: str) -> list[dict[str, Any]]:
    with db.session_scope() as session:
        query = select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.evidence_number)
        if not include_demo():
            query = query.where(Evidence.is_demo.is_(False))
        return [
            {
                "id": item.id,
                "evidence_number": item.evidence_number,
                "filename": item.original_filename,
                "verification": item.verification_status,
                "format": item.detected_format,
                "size": item.size_bytes,
            }
            for item in session.scalars(query)
        ]


def select_evidence(
    case_id: str,
    *,
    label: str = "Evidence item",
    key: str = "evidence_select",
    allow_none: bool = False,
) -> str | None:
    items = evidence_options(case_id)
    if not items:
        st.info("No evidence has been imported into this case yet.")
        return None
    labels = [
        f"{item['evidence_number']} · {item['filename']} ({item['verification']})"
        for item in items
    ]
    if allow_none:
        labels = ["— none —"] + labels
    index = 0
    chosen = st.selectbox(label, labels, index=index, key=key)
    if allow_none and chosen == "— none —":
        return None
    offset = 1 if allow_none else 0
    return items[labels.index(chosen) - offset]["id"]


def db_ready() -> bool:
    try:
        db.init_db()
        return True
    except Exception as exc:
        st.error(f"Database could not be initialised: {exc}")
        return False


def copyable(text: str, label: str = "") -> None:
    if label:
        st.caption(label)
    st.code(text, language=None)


def storage_banner() -> None:
    st.caption(
        f"Local-first · server {config.HOST}:{config.PORT} · evidence vault "
        f"`{config.STORAGE_DIR}` · no cloud uploads"
    )
