"""Hashing Laboratory UI (streaming, read-only)."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

import config
from core import evidence_manager
from core.hash_engine import (
    ALGORITHM_NOTES,
    LEGACY_ALGORITHMS,
    compare_digests,
    folder_manifest,
    hash_file,
    manifest_text,
)
from core.timeutil import human_size
from database import db
from database.models import Evidence
from ui.components import common, theme


def _run_evidence_hashes(case_id: str, evidence_ids: list[str], algorithms: list[str]) -> None:
    progress = st.progress(0.0, text="Hashing evidence…")
    rows = []
    try:
        with db.session_scope() as session:
            items = [session.get(Evidence, eid) for eid in evidence_ids]
            for index, evidence in enumerate(items, start=1):
                if evidence is None:
                    continue
                progress.progress(index / max(len(items), 1), text=f"Hashing {evidence.evidence_number}…")
                outcome = hash_file(evidence.stored_path, algorithms)
                recorded = (evidence.sha256 or "").lower()
                computed = outcome.digest("sha256")
                match = compare_digests(recorded, computed or "") if computed else "invalid"
                rows.append(
                    {
                        "Evidence": evidence.evidence_number,
                        "Filename": evidence.original_filename,
                        "Size": human_size(outcome.size),
                        "Status": outcome.status,
                        "Recorded SHA-256 match": {"match": "MATCH", "mismatch": "MISMATCH", "invalid": "n/a"}[match],
                        "Duration (ms)": outcome.duration_ms,
                        **{algo.upper(): outcome.digest(algo) or "" for algo in algorithms},
                        "Explanation": outcome.explained_status if outcome.status != "ok" else "Digest calculated.",
                    }
                )
        progress.progress(1.0, text="Done")
        st.session_state.hash_results = rows
    except Exception as exc:
        progress.empty()
        st.error(f"Hashing failed: {exc}")


def _display_hash_results() -> None:
    rows = st.session_state.get("hash_results") or []
    if not rows:
        return
    st.markdown("#### Results")
    frame = pd.DataFrame(rows)
    st.dataframe(frame, use_container_width=True, hide_index=True)
    mismatches = frame[frame["Recorded SHA-256 match"] == "MISMATCH"] if "Recorded SHA-256 match" in frame else pd.DataFrame()
    if not mismatches.empty:
        st.error("At least one stored copy does not match its recorded SHA-256. Do not treat those copies as verified.")
    st.download_button(
        "Export hash results (CSV)",
        data=frame.to_csv(index=False).encode("utf-8-sig"),
        file_name="forensix_hash_results.csv",
        mime="text/csv",
    )
    st.download_button(
        "Export hash results (JSON)",
        data=json.dumps(rows, indent=2, ensure_ascii=False),
        file_name="forensix_hash_results.json",
        mime="application/json",
    )
    if "SHA256" in frame:
        manifest = "\n".join(
            f"{row.get('SHA256', '')}  {row['Evidence']}/{row['Filename']}" for row in rows
        )
        st.download_button(
            "Export SHA-256 manifest",
            data=manifest + "\n",
            file_name="forensix_sha256_manifest.txt",
            mime="text/plain",
        )


def render() -> None:
    theme.page_header(
        "Hashing Laboratory",
        "Streaming cryptographic hashing with explicit algorithm limitations",
        chip="MODULE 04",
    )
    common.render_flash()
    theme.disclaimer(
        "A hash match shows that two observed byte sequences are identical. It does not prove origin, ownership "
        "or authenticity. MD5 and SHA-1 are legacy comparison algorithms and are not strong integrity assurance."
    )
    tabs = st.tabs(["Evidence vault", "Local file / folder", "Compare digests", "Algorithm guide"])

    with tabs[0]:
        case = common.require_case()
        items = common.evidence_options(case["id"])
        if not items:
            theme.empty_state("No evidence", "Import evidence into this case first.", "#")
        else:
            labels = {f"{item['evidence_number']} · {item['filename']}": item["id"] for item in items}
            chosen = st.multiselect("Evidence items", list(labels.keys()), default=list(labels.keys())[:1])
            algorithms = st.multiselect(
                "Algorithms",
                ["sha256", "sha512", "sha1", "md5"],
                default=["sha256"],
                help="SHA-256 is recommended. SHA-512 is stronger but longer. MD5/SHA-1 are legacy only.",
            )
            for algorithm in algorithms:
                if algorithm in LEGACY_ALGORITHMS:
                    st.warning(ALGORITHM_NOTES[algorithm])
            if st.button("Calculate hashes", type="primary", disabled=not chosen or not algorithms):
                _run_evidence_hashes(case["id"], [labels[label] for label in chosen], algorithms)
        _display_hash_results()

    with tabs[1]:
        path = st.text_input("File or folder path", placeholder=r"C:\Evidence\file.pdf")
        algorithms = st.multiselect(
            "Algorithms", ["sha256", "sha512", "sha1", "md5"], default=["sha256"], key="local_algorithms"
        )
        if st.button("Hash path", type="primary", disabled=not path.strip() or not algorithms):
            target = Path(path.strip().strip('"'))
            if target.is_file():
                progress = st.progress(0.0, text="Hashing file…")

                def progress_cb(done: int, total: int) -> None:
                    progress.progress(min(1.0, done / max(total, 1)), text=f"{human_size(done)} / {human_size(total)}")

                outcome = hash_file(target, algorithms, progress_cb=progress_cb)
                progress.progress(1.0, text="Done")
                if outcome.ok:
                    st.success(f"{target.name} · {human_size(outcome.size)} · {outcome.duration_ms} ms")
                    for algorithm in algorithms:
                        theme.hash_block(algorithm.upper(), outcome.digest(algorithm) or "")
                    st.session_state.local_hash_outcome = {
                        "path": str(target),
                        "filename": target.name,
                        "size": outcome.size,
                        "duration_ms": outcome.duration_ms,
                        "digests": outcome.digests,
                    }
                else:
                    st.error(f"{outcome.status}: {outcome.error}")
            elif target.is_dir():
                with st.spinner("Hashing folder contents (streaming, no symlinks followed)…"):
                    results = folder_manifest(target, algorithms)
                ok = [item for item in results if item.ok]
                st.success(f"Hashed {len(ok)}/{len(results)} files under {target}.")
                rows = [
                    {
                        "File": item.path,
                        "Size": item.size,
                        "Status": item.status,
                        **{algo.upper(): item.digest(algo) or "" for algo in algorithms},
                    }
                    for item in results
                ]
                frame = pd.DataFrame(rows)
                st.dataframe(frame, use_container_width=True, hide_index=True)
                st.download_button(
                    "Download folder manifest (.sha256)",
                    data=manifest_text(results, algorithms[0]),
                    file_name=f"{target.name}_manifest.sha256.txt",
                    mime="text/plain",
                )
                st.download_button(
                    "Download folder manifest (JSON)",
                    data=json.dumps(rows, indent=2, ensure_ascii=False),
                    file_name=f"{target.name}_manifest.json",
                    mime="application/json",
                )
            else:
                st.error("Path does not exist, or is not a regular file or folder.")
        outcome = st.session_state.get("local_hash_outcome")
        if outcome:
            st.caption(f"Last result: {outcome['filename']} · {outcome['duration_ms']} ms")
            for algorithm, digest in outcome["digests"].items():
                theme.hash_block(algorithm.upper(), digest)

    with tabs[2]:
        st.caption("Compare a recorded digest with a newly calculated digest, or compare two recorded values.")
        first = st.text_area("First digest", height=70)
        second = st.text_area("Second digest", height=70)
        if st.button("Compare", type="primary", disabled=not first.strip() or not second.strip()):
            result = compare_digests(first, second)
            explanation = {
                "match": "MATCH — the two supplied values are identical. This supports identical observed bytes, not provenance.",
                "mismatch": "MISMATCH — the values differ. One of the files or values has changed or belongs to different content.",
                "invalid": "UNABLE TO COMPARE — one or both values are empty or malformed.",
            }[result]
            if result == "match":
                st.success(explanation)
            elif result == "mismatch":
                st.error(explanation)
            else:
                st.warning(explanation)

        st.divider()
        case = common.active_case()
        if case:
            items = common.evidence_options(case["id"])
            if len(items) >= 1:
                labels = {f"{item['evidence_number']} · {item['filename']}": item["id"] for item in items}
                first_label = st.selectbox("First evidence", list(labels.keys()), key="cmp_first")
                second_label = st.selectbox("Second evidence", list(labels.keys()), key="cmp_second")
                if st.button("Compare evidence SHA-256"):
                    with db.session_scope() as session:
                        a = session.get(Evidence, labels[first_label])
                        b = session.get(Evidence, labels[second_label])
                        result = compare_digests(a.sha256 if a else "", b.sha256 if b else "")
                    if result == "match":
                        st.success("MATCH — both evidence records have the same recorded SHA-256.")
                    elif result == "mismatch":
                        st.warning("MISMATCH — recorded hashes differ; these are not identical byte sequences.")
                    else:
                        st.error("UNABLE TO VERIFY — one or both evidence records have no SHA-256.")

    with tabs[3]:
        rows = [
            {
                "Algorithm": algorithm.upper(),
                "Strength": "Strong" if algorithm not in LEGACY_ALGORITHMS else "Legacy only",
                "Guidance": ALGORITHM_NOTES[algorithm],
            }
            for algorithm in ("sha256", "sha512", "sha1", "md5")
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        st.markdown(
            """
**How ForensiX hashes evidence**

- Files are opened read-only and read in 1 MiB chunks; large files are never loaded into memory.
- File size and modification time are checked before and after reading. A change during hashing is reported.
- Hashes are stored per evidence item together with the algorithm, source and timestamp.
- Re-verification hashes the stored vault copy again and writes the result to the custody chain.
            """
        )
