"""Forensic dark theme and shared layout helpers."""

from __future__ import annotations

import html
from datetime import datetime

import streamlit as st

from core.timeutil import format_in_timezone, human_size

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');
:root {
  --fx-bg: #0b1420;
  --fx-panel: #101c2b;
  --fx-panel-2: #142334;
  --fx-line: #22364b;
  --fx-text: #dbe7f2;
  --fx-muted: #8ba1b7;
  --fx-cyan: #38bdf8;
  --fx-blue: #2563eb;
  --fx-green: #22c55e;
  --fx-amber: #f59e0b;
  --fx-red: #ef4444;
}
html, body, [data-testid="stAppViewContainer"] {
  background:
    radial-gradient(1100px 500px at 12% -10%, rgba(37, 99, 235, 0.12), transparent 60%),
    radial-gradient(900px 420px at 95% 0%, rgba(56, 189, 248, 0.07), transparent 55%),
    var(--fx-bg);
  color: var(--fx-text);
}
[data-testid="stHeader"] { background: rgba(11, 20, 32, 0.6); backdrop-filter: blur(6px); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0a1624 0%, #0d1a29 100%);
  border-right: 1px solid var(--fx-line);
}
[data-testid="stSidebar"] .stRadio label {
  padding: 4px 2px; border-radius: 6px; color: #c7d6e6;
}
[data-testid="stSidebar"] .stRadio label:hover { color: #ffffff; }
h1, h2, h3, h4 { color: #eaf4ff !important; letter-spacing: -0.01em; font-family: 'Space Grotesk', 'Segoe UI', system-ui, sans-serif !important; }
h1 { font-weight: 700 !important; }
p, li, span, label, .stMarkdown { color: var(--fx-text); }
small, .fx-muted { color: var(--fx-muted) !important; }
a { color: var(--fx-cyan); }
hr { border-color: var(--fx-line); }

.fx-brand { display: flex; align-items: center; gap: 10px; padding: 4px 0 14px; }
.fx-brand .mark {
  width: 38px; height: 38px; border-radius: 10px; display: grid; place-items: center;
  background: linear-gradient(145deg, #0ea5e9, #1d4ed8); color: white; font-weight: 800; font-size: 17px;
  box-shadow: 0 0 0 1px rgba(56,189,248,.35), 0 6px 20px rgba(37,99,235,.28);
}
.fx-brand .name { font-size: 20px; font-weight: 800; letter-spacing: .5px; color: #f2f8ff; line-height: 1.1; }
.fx-brand .sub { font-size: 10px; color: var(--fx-muted); letter-spacing: 1.1px; text-transform: uppercase; }
.fx-chip {
  display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px;
  border: 1px solid var(--fx-line); color: var(--fx-muted); background: rgba(255,255,255,.02);
}
.fx-panel {
  background: linear-gradient(180deg, rgba(20,35,52,.9), rgba(16,28,43,.9));
  border: 1px solid var(--fx-line); border-radius: 12px; padding: 16px 18px; margin-bottom: 12px;
}
.fx-panel h4 { margin: 0 0 6px; font-size: 13px; letter-spacing: .4px; text-transform: uppercase; color: #9fb6cc !important; }
.fx-kpi {
  background: linear-gradient(160deg, rgba(20,35,52,.95), rgba(13,26,41,.95));
  border: 1px solid var(--fx-line); border-radius: 12px; padding: 14px 16px;
  min-height: 92px; position: relative; overflow: hidden;
}
.fx-kpi:before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--fx-cyan); opacity: .8; }
.fx-kpi.green:before { background: var(--fx-green); }
.fx-kpi.amber:before { background: var(--fx-amber); }
.fx-kpi.red:before { background: var(--fx-red); }
.fx-kpi .label { color: var(--fx-muted); font-size: 11px; text-transform: uppercase; letter-spacing: .7px; }
.fx-kpi .value { color: #f2f8ff; font-size: 26px; font-weight: 750; margin-top: 4px; line-height: 1.1; }
.fx-kpi .hint { color: var(--fx-muted); font-size: 11px; margin-top: 3px; }
.fx-badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.fx-badge.green { background: rgba(34,197,94,.14); color: #4ade80; border: 1px solid rgba(34,197,94,.35); }
.fx-badge.amber { background: rgba(245,158,11,.13); color: #fbbf24; border: 1px solid rgba(245,158,11,.35); }
.fx-badge.red { background: rgba(239,68,68,.13); color: #f87171; border: 1px solid rgba(239,68,68,.35); }
.fx-badge.blue { background: rgba(56,189,248,.12); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35); }
.fx-badge.gray { background: rgba(139,161,183,.10); color: #9fb6cc; border: 1px solid var(--fx-line); }
.fx-disclaimer {
  border-left: 3px solid var(--fx-amber); background: rgba(245,158,11,.07);
  padding: 10px 14px; border-radius: 0 8px 8px 0; color: #d9c79d; font-size: 12.5px;
}
.fx-empty { text-align: center; padding: 34px 16px; border: 1px dashed var(--fx-line); border-radius: 12px; color: var(--fx-muted); }
.fx-empty .big { font-size: 30px; margin-bottom: 6px; opacity: .75; }
.fx-meta { color: var(--fx-muted); font-size: 12px; }
.fx-hash { font-family: Consolas, monospace; font-size: 12px; word-break: break-all; color: #b8d9ef; }
.fx-section { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin: 4px 0 10px; }
.fx-section .title { font-size: 25px; font-weight: 700; color: #eaf4ff; font-family: 'Space Grotesk', 'Segoe UI', system-ui, sans-serif; letter-spacing: -.01em; }
.fx-section { background: linear-gradient(90deg, rgba(56,189,248,.10), rgba(56,189,248,.02) 55%, transparent);
  border-left: 3px solid var(--fx-cyan); border-radius: 0 10px 10px 0; padding: 10px 14px; margin-bottom: 16px; border-bottom: 1px solid var(--fx-line); }
.fx-hero { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 16px; justify-content: space-between;
  background: linear-gradient(120deg, rgba(14,165,233,.16), rgba(29,78,216,.08) 55%, rgba(16,28,43,.4));
  border: 1px solid var(--fx-line); border-radius: 14px; padding: 14px 18px; margin-bottom: 18px; }
.fx-hero .t { font-family: 'Space Grotesk', 'Segoe UI', system-ui, sans-serif; font-size: 19px; font-weight: 700; color: #f2f8ff; }
.fx-hero .s { font-size: 12.5px; color: var(--fx-muted); margin-top: 2px; }
[data-testid="stSidebar"] .stRadio label { padding: 8px 12px; margin: 2px 0; font-size: 14px; }
[data-testid="stSidebar"] .stRadio label:hover { background: rgba(56,189,248,.08); }
.fx-kpi .value { font-family: 'Space Grotesk', inherit; }
[data-testid="stMainBlockContainer"] { padding-top: 3.2rem; max-width: 1280px; }
.fx-hash, .fx-codehash { font-family: 'JetBrains Mono', Consolas, monospace !important; }
.fx-section .sub { font-size: 12px; color: var(--fx-muted); }

div[data-testid="stMetric"] {
  background: linear-gradient(160deg, rgba(20,35,52,.95), rgba(13,26,41,.95));
  border: 1px solid var(--fx-line); border-radius: 12px; padding: 12px 14px;
}
div[data-testid="stMetric"] label { color: var(--fx-muted) !important; }
div[data-testid="stMetricValue"] { color: #f2f8ff !important; }

.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
  border-radius: 8px; border: 1px solid #2a4a68; background: #16283a; color: #dcebf8;
  font-weight: 600; transition: all .15s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover, .stFormSubmitButton > button:hover {
  border-color: var(--fx-cyan); color: #ffffff; background: #1a3146;
}
.stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] {
  background: linear-gradient(145deg, #0b84c4, #1d4ed8); border-color: #2f7fc1; color: #fff;
}
.stTextInput input, .stTextArea textarea, .stNumberInput input, .stDateInput input,
div[data-baseweb="select"] > div, .stMultiSelect div[data-baseweb="select"] > div {
  background: #0d1a29 !important; border-color: var(--fx-line) !important; color: var(--fx-text) !important;
}
div[data-testid="stDataFrame"] { border: 1px solid var(--fx-line); border-radius: 10px; }
div[data-testid="stExpander"] { border: 1px solid var(--fx-line); border-radius: 10px; background: rgba(16,28,43,.55); }
div[data-testid="stTabs"] button { color: var(--fx-muted); }
div[data-testid="stTabs"] button[aria-selected="true"] { color: var(--fx-cyan); }
div[data-testid="stFileUploaderDropzone"] { background: #0d1a29; border: 1px dashed #2a4a68; }
code { color: #a5d8f5; background: rgba(56,189,248,.07); }
div[data-testid="stAlert"] { border-radius: 10px; }
.fx-codehash { font-family: Consolas, monospace; font-size: 12.5px; padding: 8px 10px; background:#0a1521;
  border:1px solid var(--fx-line); border-radius:8px; word-break: break-all; color:#b8d9ef; }
/* a11y + polish (frontend-skill pass, docs/FRONTEND_UPGRADE.md) */
::selection { background: rgba(56,189,248,.35); }
:focus-visible { outline: 2px solid var(--fx-cyan); outline-offset: 2px; }
[data-testid="stSidebar"] .stRadio label:has(input:checked) {
  background: rgba(56,189,248,.14); color: #ffffff; box-shadow: inset 2px 0 0 var(--fx-cyan);
}
.fx-kpi .value, div[data-testid="stMetricValue"] { font-variant-numeric: tabular-nums; }
*::-webkit-scrollbar { width: 10px; height: 10px; }
*::-webkit-scrollbar-thumb { background: #22364b; border-radius: 6px; }
*::-webkit-scrollbar-track { background: transparent; }
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { transition: none !important; animation: none !important; }
}
</style>
"""


def apply_theme() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def page_header(title: str, subtitle: str = "", chip: str = "") -> None:
    chip_html = f'<span class="fx-chip">{html.escape(chip)}</span>' if chip else ""
    st.markdown(
        f"""
        <div class="fx-section">
          <div>
            <div class="title">{html.escape(title)}</div>
            <div class="sub">{html.escape(subtitle)}</div>
          </div>
          {chip_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def kpi(label: str, value: str | int, hint: str = "", tone: str = "") -> None:
    st.markdown(
        f"""
        <div class="fx-kpi {tone}">
          <div class="label">{html.escape(label)}</div>
          <div class="value">{html.escape(str(value))}</div>
          <div class="hint">{html.escape(hint)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def badge(text: str, tone: str = "gray") -> str:
    return f'<span class="fx-badge {tone}">{html.escape(str(text))}</span>'


def verification_badge(status: str) -> str:
    tone = {
        "Verified": "green",
        "Mismatch": "red",
        "Failed": "red",
        "Pending": "amber",
        "Unverified": "gray",
    }.get(status, "gray")
    return badge(status, tone)


def status_badge(status: str) -> str:
    tone = {
        "Open": "blue",
        "In Progress": "blue",
        "Under Review": "amber",
        "Completed": "green",
        "Archived": "gray",
        "Low": "gray",
        "Medium": "blue",
        "High": "amber",
        "Critical": "red",
    }.get(status, "gray")
    return badge(status, tone)


def empty_state(title: str, message: str, icon: str = "⌕") -> None:
    st.markdown(
        f"""
        <div class="fx-empty">
          <div class="big">{html.escape(icon)}</div>
          <div style="font-weight:650;color:#cfe0f0">{html.escape(title)}</div>
          <div style="margin-top:4px">{html.escape(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def disclaimer(text: str) -> None:
    st.markdown(f'<div class="fx-disclaimer">{html.escape(text)}</div>', unsafe_allow_html=True)


def hash_block(label: str, digest: str) -> None:
    st.markdown(
        f'<div class="fx-meta">{html.escape(label)}</div>'
        f'<div class="fx-codehash">{html.escape(digest or "unavailable")}</div>',
        unsafe_allow_html=True,
    )


def format_ts(value: datetime | None, timezone_name: str = "UTC") -> str:
    return format_in_timezone(value, timezone_name)


def size_label(value: int | float | None) -> str:
    return human_size(value)
