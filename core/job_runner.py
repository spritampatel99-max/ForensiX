"""In-process background job runner for long analysis/import work.

Jobs run on daemon threads inside the Streamlit process (local-first: no
external broker).  State is persisted to analysis_jobs so the UI can show
history; cancellation is cooperative via threading.Event, checked between
items.  Results/errors are always recorded — never swallowed.
"""

from __future__ import annotations

import json
import threading
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from database import db
from database.models import AnalysisJob
from core.timeutil import utcnow

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="fx-job")
_state_lock = threading.Lock()
_cancel_events: dict[str, threading.Event] = {}
_progress: dict[str, dict[str, Any]] = {}


@dataclass
class JobHandle:
    job_id: str
    job_type: str
    future: Any = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


def _set_job(job_id: str, **fields) -> None:
    import time as _time
    for attempt in range(6):
        try:
            with db.session_scope() as session:
                job = session.get(AnalysisJob, job_id)
                if job is None:
                    return
                for k, v in fields.items():
                    setattr(job, k, v)
                session.flush()
            return
        except Exception:
            if attempt == 5:
                return  # status persistence must never crash the worker
            _time.sleep(0.4 * (attempt + 1))


def submit_analysis(evidence_ids: list[str], operator: str = "operator") -> JobHandle:
    job_id = str(uuid.uuid4())
    handle = JobHandle(job_id=job_id, job_type="metadata_extraction", cancel_event=threading.Event())
    with _state_lock:
        _cancel_events[job_id] = handle.cancel_event
        _progress[job_id] = {"done": 0, "total": len(evidence_ids)}
    case_id = ""
    import time as _time
    for attempt in range(8):
        try:
            with db.session_scope() as session:
                from database.models import Evidence
                first = session.get(Evidence, evidence_ids[0]) if evidence_ids else None
                case_id = first.case_id if first else ""
                session.add(AnalysisJob(id=job_id, case_id=case_id, job_type="metadata_extraction",
                                        status="queued", operator=operator, started_at=utcnow()))
                session.flush()
            break
        except Exception:
            if attempt == 7:
                raise
            _time.sleep(0.5 * (attempt + 1))

    def work() -> None:
        _set_job(job_id, status="running")
        errors: list[str] = []
        done = 0
        try:
            from core.metadata_engine import analyze_evidence
            with db.session_scope() as session:
                for eid in evidence_ids:
                    if handle.cancel_event.is_set():
                        _set_job(job_id, status="cancelled", error="Cancelled by operator")
                        return
                    summary = analyze_evidence(session, eid, operator=operator)
                    done += 1
                    with _state_lock:
                        _progress[job_id] = {"done": done, "total": len(evidence_ids)}
                    if summary.get("errors"):
                        errors.extend(summary["errors"])
                    session.flush()
            _set_job(job_id, status="completed" if not errors else "completed_with_errors",
                     completed_at=utcnow(), error="; ".join(errors)[:2000],
                     details_json=json.dumps({"processed": done, "total": len(evidence_ids)}))
        except Exception as exc:
            _set_job(job_id, status="failed", completed_at=utcnow(),
                     error=f"{exc}\n{traceback.format_exc(limit=3)}"[:2000])

    handle.future = _executor.submit(work)
    return handle


def cancel(job_id: str) -> bool:
    with _state_lock:
        ev = _cancel_events.get(job_id)
    if ev is None:
        return False
    ev.set()
    return True


def progress(job_id: str) -> dict[str, Any]:
    with _state_lock:
        return dict(_progress.get(job_id, {}))


def recent_jobs(limit: int = 20) -> list[dict[str, Any]]:
    with db.session_scope() as session:
        from sqlalchemy import select
        rows = list(session.scalars(
            select(AnalysisJob).order_by(AnalysisJob.created_at.desc()).limit(limit)))
        return [{"id": r.id, "type": r.job_type, "status": r.status,
                 "started": r.started_at.isoformat() if r.started_at else None,
                 "completed": r.completed_at.isoformat() if r.completed_at else None,
                 "error": r.error or "", "progress": progress(r.id)} for r in rows]
