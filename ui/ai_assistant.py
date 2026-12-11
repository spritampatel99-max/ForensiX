"""AI Help page (optional NVIDIA AI). Everything works offline without it."""
from __future__ import annotations

import streamlit as st

from core import nvidia_ai
from core.case_manager import case_summary
from database import db
from ui.components import common, theme

QUICK_PROMPTS = [
    "Explain how evidence import works in ForensiX, step by step.",
    "What does a SHA-256 match actually prove — and what does it not prove?",
    "How do I build a timeline from image and PDF metadata?",
    "Write a limitations paragraph I can adapt for a student lab report.",
    "My evidence shows a format mismatch warning. What should I check next?",
]


def render() -> None:
    theme.page_header("AI Help — NVIDIA", "Optional AI assistant for learning and guidance", chip="OPTIONAL · OFFLINE BY DEFAULT")
    theme.disclaimer(
        "Privacy: questions are sent to NVIDIA only when you click Ask, and only together with the "
        "question text plus optional case-level counts. Evidence file contents, bytes and paths are "
        "NEVER sent. ForensiX works fully offline without a key."
    )
    st.session_state.setdefault("ai_history", [])
    st.session_state.setdefault("nvidia_session_key", "")

    configured = nvidia_ai.is_configured(st.session_state.get("nvidia_session_key"))
    status_cols = st.columns(3)
    status_cols[0].metric("NVIDIA API key", "Configured" if configured else "Not set", "env var or session field below")
    status_cols[1].metric("Model", nvidia_ai.default_model())
    status_cols[2].metric("Endpoint", nvidia_ai.base_url().replace("https://", ""))

    with st.expander("Configure NVIDIA AI (optional)", expanded=not configured):
        st.caption(
            "Get a key from build.nvidia.com (free tier), then either set the environment variable "
            "`FORENSIX_NVIDIA_API_KEY` (recommended, persists) or paste it here for this browser "
            "session only — session keys are never saved to the database or disk."
        )
        key_val = st.text_input("API key (session only)", type="password", key="nvidia_key_input",
                                placeholder="nvapi-…")
        model_val = st.text_input("Model", value=nvidia_ai.default_model(), key="nvidia_model_input",
                                  help="Any chat model enabled on your NVIDIA account, e.g. meta/llama-3.1-8b-instruct")
        c1, c2 = st.columns(2)
        if c1.button("Use this key for this session", width='stretch'):
            st.session_state.nvidia_session_key = key_val.strip()
            st.success("Session key set (not persisted).") if key_val.strip() else st.warning("Paste a key first.")
        if c2.button("Test connection", width='stretch'):
            with st.spinner("Contacting NVIDIA…"):
                result = nvidia_ai.test_connection(api_key=key_val.strip() or None, model=model_val.strip() or None)
            if result["ok"]:
                st.success(f"Connected · model {result['model']} · reply: {result.get('reply_preview')}")
            else:
                st.error(result.get("error", "Connection failed."))

    case = common.active_case()
    include_context = st.checkbox(
        "Attach case-context (title/status/counts only — no file contents or paths)",
        value=True,
    )
    context_text = ""
    if include_context and case:
        with db.session_scope() as session:
            summary = case_summary(session, case["id"])
        summary.update({"case_number": case["case_number"], "status": case["status"], "title": case["title"]})
        context_text = nvidia_ai.case_context(summary)
        st.caption(f"Context that would be sent:\n\n{context_text or '(none)'}")

    st.markdown("#### Ask a question")
    quick_cols = st.columns(len(QUICK_PROMPTS))
    for col, prompt in zip(quick_cols, QUICK_PROMPTS):
        if col.button("💡", help=prompt, width='stretch'):
            st.session_state.ai_prefill = prompt
    question = st.text_area("Your question", value=st.session_state.pop("ai_prefill", ""), height=90,
                            placeholder="e.g. How should I document chain of custody for this case?")
    if st.button("Ask NVIDIA AI", type="primary", width='stretch'):
        try:
            with st.spinner("Asking NVIDIA AI…"):
                answer = nvidia_ai.ask(
                    question,
                    api_key=st.session_state.get("nvidia_session_key") or None,
                    model=st.session_state.get("nvidia_model_input") or None,
                    history=st.session_state.ai_history,
                    context=context_text,
                )
            st.session_state.ai_history.append({"role": "user", "content": question})
            st.session_state.ai_history.append({"role": "assistant", "content": answer})
            st.rerun()
        except nvidia_ai.NvidiaAiError as exc:
            st.error(str(exc))

    if st.session_state.ai_history:
        st.divider()
        st.markdown("#### Conversation")
        for turn in st.session_state.ai_history:
            if turn["role"] == "user":
                st.markdown(f"**You:** {turn['content']}")
            else:
                st.markdown(f"**NVIDIA AI:** {turn['content']}")
        if st.button("Clear conversation"):
            st.session_state.ai_history = []
            st.rerun()
    st.caption(
        "AI answers are guidance only — verify against docs/FORENSIC_METHODOLOGY.md and your evidence. "
        "Never paste evidence contents into the question box."
    )
