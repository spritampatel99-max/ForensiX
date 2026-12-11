"""File identification and signature analysis UI."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

from core import evidence_manager
from core.file_identifier import identify_file, read_header, hex_dump
from core.metadata_engine import choose_analyzers
from core.timeutil import human_size
from database import db
from database.models import Evidence
from ui.components import common, theme


def _render_identification(identification, stored_path: Path) -> None:
    tone = "red" if identification.mismatch else ("amber" if identification.is_unknown else "green")
    st.markdown(
        f"### {identification.detected_format} &nbsp; {theme.badge(identification.confidence + ' confidence', tone)}",
        unsafe_allow_html=True,
    )
    if identification.mismatch and identification.warning:
        st.error(identification.warning)
    elif identification.warning:
        st.warning(identification.warning)

    rows = [
        {"Property": "Filename extension", "Value": identification.extension or "(none)"},
        {"Property": "Detected format", "Value": identification.detected_format},
        {"Property": "Detected MIME type", "Value": identification.mime_type},
        {"Property": "Detected family", "Value": identification.detected_family or "unknown"},
        {"Property": "Extension family", "Value": identification.extension_family or "unknown"},
        {"Property": "Identification method", "Value": identification.signature_method},
        {"Property": "Confidence", "Value": identification.confidence},
        {"Property": "Expected extensions", "Value": ", ".join(identification.expected_extensions) or "not documented"},
        {"Property": "File size", "Value": f"{identification.size_bytes} bytes ({human_size(identification.size_bytes)})"},
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.markdown("#### Header bytes")
    st.caption("First bytes of the stored copy. Reading a header never executes the file.")
    try:
        header = read_header(stored_path)
        st.code(hex_dump(header, max_bytes=256), language=None)
        st.caption(f"Hex dump length: {min(len(header), 256)} bytes out of a {len(header)}-byte header read.")
    except OSError as exc:
        st.error(f"Header could not be read: {exc}")

    if identification.details:
        st.markdown("#### Identification details")
        for detail in identification.details:
            st.write(f"• {detail}")

    st.download_button(
        "Export identification JSON",
        data=json.dumps(identification.__dict__, indent=2, ensure_ascii=False),
        file_name=f"identification_{Path(identification.path).name}.json",
        mime="application/json",
    )


def render() -> None:
    theme.page_header(
        "File Analysis & Signature Identification",
        "Content-based format detection, extension mismatch warnings and header inspection",
        chip="MODULE 05",
    )
    st.caption(
        "ForensiX does not rely on filename extensions alone. The documented signature table is intentionally "
        "limited; formats outside it are reported as unknown rather than guessed. No file is executed."
    )
    case = common.require_case()
    tabs = st.tabs(["Evidence item", "Local file", "Signature reference"])

    with tabs[0]:
        items = common.evidence_options(case["id"])
        if not items:
            theme.empty_state("No evidence", "Import evidence to run identification.", "⌕")
        else:
            labels = {f"{item['evidence_number']} · {item['filename']}": item["id"] for item in items}
            chosen = st.selectbox("Evidence item", list(labels.keys()), key="analysis_evidence")
            if st.button("Identify stored evidence", type="primary"):
                with db.session_scope() as session:
                    evidence = session.get(Evidence, labels[chosen])
                    if evidence is None:
                        st.error("Evidence record not found.")
                    else:
                        stored_path = Path(evidence.stored_path)
                        identification = identify_file(stored_path, filename_extension=evidence.extension)
                        record = {
                            "number": evidence.evidence_number,
                            "filename": evidence.original_filename,
                            "format": evidence.detected_format,
                            "mime": evidence.mime_type,
                            "analyzers": choose_analyzers(evidence, identification),
                            "stored_path": str(stored_path),
                        }
                st.session_state.identification_view = {"record": record, "identification": identification}
            view = st.session_state.get("identification_view")
            if view:
                record = view["record"]
                st.caption(
                    f"{record['number']} · {record['filename']} · stored format at import: "
                    f"{record['format']} ({record['mime']})"
                )
                st.caption("Analyzer modules that would run for this item: " + (", ".join(record["analyzers"]) or "general metadata only"))
                _render_identification(view["identification"], Path(record["stored_path"]))

    with tabs[1]:
        path_text = st.text_input("Local file path", placeholder=r"C:\Evidence\suspicious.jpg")
        if st.button("Identify local file", type="primary", disabled=not path_text.strip()):
            path = Path(path_text.strip().strip('"'))
            if not path.is_file():
                st.error("File not found or is not a regular file.")
            else:
                identification = identify_file(path)
                if identification.error:
                    st.error(identification.error)
                _render_identification(identification, path)
                st.session_state.local_identification = identification

    with tabs[2]:
        from core.file_identifier import EXTENSION_FAMILIES, SIGNATURES

        st.markdown("#### Documented signature table")
        st.caption(
            "This is the complete list used by the application. New signatures must be added deliberately and "
            "documented; the table does not attempt to cover every possible format."
        )
        rows = [
            {
                "Format": signature.format_name,
                "MIME type": signature.mime_type,
                "Offset": signature.offset,
                "Magic (hex)": signature.magic.hex(" "),
                "Extensions": ", ".join(signature.extensions) or "(any)",
                "Notes": signature.description,
            }
            for signature in SIGNATURES
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        st.markdown("#### Extension families used for mismatch checks")
        st.dataframe(
            pd.DataFrame(
                [{"Extension": extension, "Expected family": family} for extension, family in sorted(EXTENSION_FAMILIES.items())]
            ),
            use_container_width=True,
            hide_index=True,
        )
        theme.disclaimer(
            "Signature identification is evidence of what the bytes look like, not proof of safe or malicious intent. "
            "A missing signature means the format was not recognised — not that the file is safe."
        )
