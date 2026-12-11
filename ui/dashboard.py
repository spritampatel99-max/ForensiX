"""Dashboard: real database statistics and charts (no fabricated numbers)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sqlalchemy import func, select

from core.timeutil import human_size
from database import db
from database.models import (
    AnalysisJob,
    AuditEvent,
    Case,
    Evidence,
    GeneratedReport,
    TimelineEvent,
)
from ui.components import common, theme

CHART_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color="#b9cede", size=12),
    margin=dict(l=10, r=10, t=36, b=10),
    legend=dict(bgcolor="rgba(0,0,0,0)"),
)


def _style(fig: go.Figure, height: int = 260) -> go.Figure:
    fig.update_layout(height=height, **CHART_LAYOUT)
    fig.update_xaxes(gridcolor="rgba(255,255,255,0.06)", zeroline=False)
    fig.update_yaxes(gridcolor="rgba(255,255,255,0.06)", zeroline=False)
    return fig


def _load(include_demo: bool) -> dict:
    with db.session_scope() as session:
        case_query = select(Case)
        if not include_demo:
            case_query = case_query.where(Case.is_demo.is_(False))
        cases = list(session.scalars(case_query))
        case_ids = [case.id for case in cases]

        evidence_query = select(Evidence)
        if not include_demo:
            evidence_query = evidence_query.where(Evidence.is_demo.is_(False))
        evidence = list(session.scalars(evidence_query))

        jobs_pending = session.scalar(
            select(func.count(AnalysisJob.id)).where(AnalysisJob.status.in_(["queued", "running"]))
        ) or 0
        reports_count = session.scalar(
            select(func.count(GeneratedReport.id)).where(
                *([] if include_demo else [GeneratedReport.is_demo.is_(False)])
            )
        ) or 0
        events = list(
            session.scalars(
                select(AuditEvent)
                .where(*([] if include_demo else [AuditEvent.is_demo.is_(False)]))
                .order_by(AuditEvent.created_at.desc())
                .limit(18)
            )
        )
        case_activity = session.execute(
            select(AuditEvent.created_at, AuditEvent.event_type)
            .where(AuditEvent.created_at >= datetime.utcnow() - timedelta(days=30))
            .order_by(AuditEvent.created_at)
        ).all()

        return {
            "cases": [
                {"id": c.id, "status": c.status, "priority": c.priority, "is_demo": c.is_demo, "created_at": c.created_at}
                for c in cases
            ],
            "evidence": [
                {
                    "id": e.id,
                    "case_id": e.case_id,
                    "extension": e.extension or "(none)",
                    "size": e.size_bytes,
                    "verification": e.verification_status,
                    "imported_at": e.imported_at,
                    "is_demo": e.is_demo,
                }
                for e in evidence
            ],
            "case_ids": case_ids,
            "jobs_pending": jobs_pending,
            "reports": reports_count,
            "events": [
                {
                    "event_type": e.event_type,
                    "description": e.description,
                    "actor": e.actor,
                    "created_at": e.created_at,
                    "is_demo": e.is_demo,
                    "case_id": e.case_id,
                }
                for e in events
            ],
            "activity": [(row[0], row[1]) for row in case_activity],
        }


def _activity_icon(event_type: str) -> str:
    return {
        "case_created": "◈",
        "case_updated": "✎",
        "case_status_changed": "⇄",
        "evidence_imported": "⬇",
        "integrity_checked": "✓",
        "metadata_extracted": "⌕",
        "report_generated": "▤",
        "note_created": "✍",
        "note_updated": "✎",
        "analysis_failed": "!",
        "demo_data_generated": "◇",
        "demo_data_removed": "◇",
    }.get(event_type, "•")


def render() -> None:
    include_demo = common.include_demo()
    data = _load(include_demo)

    theme.page_header(
        "Investigation Dashboard",
        "Live operational overview from the local ForensiX database",
        chip="LOCAL · OFFLINE",
    )
    if include_demo:
        demo_case_count = sum(1 for case in data["cases"] if case["is_demo"])
        if demo_case_count:
            st.markdown(
                f'<div class="fx-disclaimer">Demonstration data is included in the figures below '
                f'({demo_case_count} demo case(s), marked DEMONSTRATION DATA). Use the sidebar toggle to exclude it.</div>',
                unsafe_allow_html=True,
            )

    cases = data["cases"]
    evidence = data["evidence"]
    total_cases = len(cases)
    active_cases = sum(1 for case in cases if case["status"] not in {"Completed", "Archived"})
    closed_cases = sum(1 for case in cases if case["status"] == "Completed")
    verified = sum(1 for item in evidence if item["verification"] == "Verified")
    mismatches = sum(1 for item in evidence if item["verification"] in {"Mismatch", "Failed"})
    pending = sum(1 for item in evidence if item["verification"] in {"Unverified", "Pending"})
    total_size = sum(item["size"] for item in evidence)

    row1 = st.columns(4)
    with row1[0]:
        theme.kpi("Total cases", total_cases, "All investigation cases")
    with row1[1]:
        theme.kpi("Active cases", active_cases, "Open, in progress or under review", "blue")
    with row1[2]:
        theme.kpi("Closed cases", closed_cases, "Status completed", "green")
    with row1[3]:
        theme.kpi("Evidence items", len(evidence), f"{human_size(total_size)} stored", "blue")

    row2 = st.columns(4)
    with row2[0]:
        theme.kpi("Verified evidence", verified, "SHA-256 re-verified", "green")
    with row2[1]:
        theme.kpi("Integrity failures", mismatches, "Mismatch or verification failed", "red" if mismatches else "")
    with row2[2]:
        theme.kpi("Unverified / pending", pending, "Not yet verified", "amber" if pending else "")
    with row2[3]:
        theme.kpi(
            "Reports generated",
            data["reports"],
            f"{data['jobs_pending']} analysis job(s) queued/running",
        )

    st.write("")
    left, right = st.columns([1.55, 1])

    with left:
        st.markdown('<div class="fx-panel"><h4>Evidence imports · last 30 days</h4>', unsafe_allow_html=True)
        if evidence:
            frame = pd.DataFrame(
                [{"date": item["imported_at"].date(), "count": 1} for item in evidence if item["imported_at"]]
            )
            daily = frame.groupby("date").sum().reset_index()
            fig = px.bar(daily, x="date", y="count", labels={"date": "", "count": "Imports"})
            fig.update_traces(marker_color="#38bdf8", marker_line_width=0)
            st.plotly_chart(_style(fig), use_container_width=True, config={"displayModeBar": False})
        else:
            theme.empty_state("No imports yet", "Import evidence to populate this chart.", "⬇")
        st.markdown("</div>", unsafe_allow_html=True)

    with right:
        st.markdown('<div class="fx-panel"><h4>Integrity status</h4>', unsafe_allow_html=True)
        if evidence:
            statuses = Counter(item["verification"] for item in evidence)
            labels = list(statuses.keys())
            values = [statuses[label] for label in labels]
            color_map = {
                "Verified": "#22c55e",
                "Unverified": "#64748b",
                "Pending": "#f59e0b",
                "Mismatch": "#ef4444",
                "Failed": "#b91c1c",
            }
            fig = go.Figure(
                go.Pie(
                    labels=labels,
                    values=values,
                    hole=0.62,
                    marker=dict(colors=[color_map.get(label, "#38bdf8") for label in labels]),
                    textinfo="label+value",
                    textfont=dict(size=11),
                )
            )
            fig.update_layout(showlegend=False, height=260, margin=dict(l=8, r=8, t=8, b=8), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#b9cede", size=12))
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
        else:
            theme.empty_state("No evidence", "Integrity results appear after import.", "✓")
        st.markdown("</div>", unsafe_allow_html=True)

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        st.markdown('<div class="fx-panel"><h4>Evidence types</h4>', unsafe_allow_html=True)
        if evidence:
            counts = Counter(item["extension"] for item in evidence).most_common(8)
            frame = pd.DataFrame(counts, columns=["type", "count"])
            fig = px.bar(frame, x="count", y="type", orientation="h")
            fig.update_traces(marker_color="#2563eb")
            fig.update_yaxes(categoryorder="total ascending")
            st.plotly_chart(
                _style(fig, 250).update_layout(margin=dict(l=6, r=8, t=6, b=6), yaxis_title=""),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            theme.empty_state("No data", "Import evidence to see types.", "⌗")
        st.markdown("</div>", unsafe_allow_html=True)

    with col_b:
        st.markdown('<div class="fx-panel"><h4>Case status</h4>', unsafe_allow_html=True)
        if cases:
            counts = Counter(case["status"] for case in cases)
            fig = go.Figure(
                go.Bar(
                    x=list(counts.keys()),
                    y=list(counts.values()),
                    marker_color=["#38bdf8", "#2563eb", "#f59e0b", "#22c55e", "#64748b"][: len(counts)],
                )
            )
            st.plotly_chart(
                _style(fig, 250).update_layout(margin=dict(l=6, r=8, t=6, b=6), xaxis_title="", yaxis_title=""),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            theme.empty_state("No cases", "Create a case to get started.", "◈")
        st.markdown("</div>", unsafe_allow_html=True)

    with col_c:
        st.markdown('<div class="fx-panel"><h4>File size distribution</h4>', unsafe_allow_html=True)
        if evidence:
            buckets = [0, 0, 0, 0, 0]
            labels = ["< 1 MB", "1–10 MB", "10–100 MB", "100 MB–1 GB", "≥ 1 GB"]
            for item in evidence:
                size = item["size"]
                if size < 1024**2:
                    buckets[0] += 1
                elif size < 10 * 1024**2:
                    buckets[1] += 1
                elif size < 100 * 1024**2:
                    buckets[2] += 1
                elif size < 1024**3:
                    buckets[3] += 1
                else:
                    buckets[4] += 1
            fig = go.Figure(go.Bar(x=labels, y=buckets, marker_color="#0ea5e9"))
            st.plotly_chart(
                _style(fig, 250).update_layout(margin=dict(l=6, r=8, t=6, b=6), xaxis_title="", yaxis_title=""),
                use_container_width=True,
                config={"displayModeBar": False},
            )
        else:
            theme.empty_state("No data", "Size distribution appears after import.", "◫")
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown('<div class="fx-panel"><h4>Recent investigation activity</h4>', unsafe_allow_html=True)
    if data["events"]:
        rows = []
        for event in data["events"]:
            rows.append(
                {
                    "": _activity_icon(event["event_type"]),
                    "When (UTC)": event["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
                    "Event": event["event_type"].replace("_", " ").title(),
                    "Detail": event["description"],
                    "Operator": event["actor"] or "—",
                    "Demo": "yes" if event["is_demo"] else "",
                }
            )
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True, height=330)
    else:
        theme.empty_state("No activity yet", "Create a case or import evidence to begin.", "◷")
    st.markdown("</div>", unsafe_allow_html=True)

    theme.disclaimer(
        "Every figure on this page is read from the local SQLite database. Demonstration records are "
        "labelled and can be excluded with the sidebar toggle. ForensiX does not upload evidence or telemetry."
    )
