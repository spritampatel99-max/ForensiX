"""Optional NVIDIA AI assistant (NIM / build.nvidia.com, OpenAI-compatible).

Privacy contract (enforced by the UI + this module):
- OFF unless a key is configured AND the user explicitly asks a question.
- NEVER sends evidence file contents, file bytes, stored paths, hashes of
  evidence content blobs, or database dumps.  The only context that may be
  attached is what the caller explicitly builds: case title/status + counts.
- Uses only the Python standard library (urllib) — no extra dependency.
- API key comes from FORENSIX_NVIDIA_API_KEY env var or the per-session UI
  field.  It is never written to the database or to disk by this module.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_MODEL = "meta/llama-3.1-8b-instruct"
SYSTEM_PROMPT = (
    "You are the in-app help assistant for ForensiX, a local digital forensics toolkit. "
    "Explain features, workflows and forensics concepts in plain language for beginners. "
    "Always remind users that ForensiX is not court-certified, file copying is not disk imaging, "
    "hash matches prove identical bytes not provenance, and metadata can be forged. "
    "Never invent case facts. Keep answers concise."
)


class NvidiaAiError(RuntimeError):
    pass


def base_url() -> str:
    return (os.environ.get("FORENSIX_NVIDIA_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")


def default_model() -> str:
    return (os.environ.get("FORENSIX_NVIDIA_MODEL") or DEFAULT_MODEL).strip()


def configured_key(session_key: str | None = None) -> str:
    return (session_key or os.environ.get("FORENSIX_NVIDIA_API_KEY") or "").strip()


def is_configured(session_key: str | None = None) -> bool:
    return bool(configured_key(session_key))


def _post_chat(messages: list[dict[str, str]], *, api_key: str, model: str, timeout: float = 60.0,
               opener=None) -> str:
    """POST one chat completion; `opener` is injectable for tests."""
    payload = json.dumps({"model": model, "messages": messages, "temperature": 0.3, "max_tokens": 1200}).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url()}/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        hints = {
            401: "API key rejected (401). Check FORENSIX_NVIDIA_API_KEY.",
            403: "Forbidden (403) — the key/model may not be enabled for this account.",
            404: "Model not found (404) — set FORENSIX_NVIDIA_MODEL to a model enabled on your NVIDIA account.",
            429: "Rate limited (429) — wait a moment and retry.",
        }
        raise NvidiaAiError(hints.get(exc.code, f"NVIDIA API HTTP {exc.code}. {detail}")) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise NvidiaAiError(
            "Could not reach the NVIDIA API. ForensiX works fully offline without AI help — "
            f"check your connection/proxy. ({exc})"
        ) from exc
    try:
        data = json.loads(body.decode("utf-8"))
        return str(data["choices"][0]["message"]["content"]).strip()
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        raise NvidiaAiError(f"Unexpected NVIDIA API response shape: {exc}") from exc


def ask(question: str, *, api_key: str | None = None, model: str | None = None,
        history: list[dict[str, str]] | None = None, context: str = "", opener=None) -> str:
    key = configured_key(api_key)
    if not key:
        raise NvidiaAiError(
            "No NVIDIA API key configured. Set FORENSIX_NVIDIA_API_KEY (or paste a key in the "
            "AI Help page for this session only), then try again."
        )
    if len((question or "").strip()) < 3:
        raise NvidiaAiError("Type a question first (at least a few characters).")
    messages: list[dict[str, str]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    if context.strip():
        messages.append({"role": "system", "content": f"Current ForensiX context (metadata only):\n{context.strip()[:1500]}"})
    for turn in (history or [])[-6:]:
        if turn.get("role") in ("user", "assistant") and str(turn.get("content", "")).strip():
            messages.append({"role": turn["role"], "content": str(turn["content"])[:4000]})
    messages.append({"role": "user", "content": question.strip()[:4000]})
    return _post_chat(messages, api_key=key, model=(model or default_model()).strip(), opener=opener)


def test_connection(*, api_key: str | None = None, model: str | None = None, opener=None) -> dict[str, Any]:
    """One tiny round-trip used by the UI 'Test connection' button."""
    started_ok = False
    try:
        reply = ask("Reply with exactly: OK", api_key=api_key, model=model, opener=opener)
        started_ok = "OK" in reply.upper()
        return {"ok": started_ok, "model": (model or default_model()), "base_url": base_url(),
                "reply_preview": reply[:120]}
    except NvidiaAiError as exc:
        return {"ok": False, "model": (model or default_model()), "base_url": base_url(), "error": str(exc)}


def case_context(summary: dict[str, Any] | None) -> str:
    """Build the ONLY context we ever send: case-level metadata + counts.

    Deliberately excludes filenames' contents, paths and hash values usage is
    limited to counts — even those are omitted unless provided by the caller.
    """
    if not summary:
        return ""
    parts = []
    if summary.get("case_number"):
        parts.append(f"Case: {summary['case_number']} ({summary.get('status', '')})")
    if summary.get("title"):
        parts.append(f"Title: {summary['title']}")
    for label, key in (("Evidence items", "evidence_count"), ("Verified", "verified"),
                       ("Timeline events", "timeline_count"), ("Notes", "notes_count")):
        if summary.get(key) is not None:
            parts.append(f"{label}: {summary[key]}")
    return "\n".join(parts)
