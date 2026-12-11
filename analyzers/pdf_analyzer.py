"""PDF metadata inspection using PyMuPDF (read-only)."""

from __future__ import annotations

import re
from pathlib import Path

from analyzers.base import AnalysisOutput

try:
    import fitz  # PyMuPDF
    PYMUPDF_AVAILABLE = True
except ImportError:  # pragma: no cover
    PYMUPDF_AVAILABLE = False


PDF_DATE = re.compile(r"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?")


def pdf_date_to_iso(value: str) -> str:
    """Convert a PDF ``D:YYYYMMDDHHmmSS`` date to a readable ISO-like string.

    PDF dates can carry an offset such as ``+02'00'``.  We only normalise the
    numeric part and keep the offset when it is unambiguous.
    """
    text = str(value or "").strip()
    match = PDF_DATE.match(text)
    if not match:
        return text
    parts = list(match.groups())
    year = parts[0]
    month = parts[1] or "01"
    day = parts[2] or "01"
    hour = parts[3] or "00"
    minute = parts[4] or "00"
    second = parts[5] or "00"
    base = f"{year}-{month}-{day}T{hour}:{minute}:{second}"
    offset = re.search(r"([+-])(\d{2})'?(\d{2})'?\s*$", text)
    if offset:
        base += f"{offset.group(1)}{offset.group(2)}:{offset.group(3)}"
    return base


def analyze_pdf(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="pdf_analyzer", category="pdf")
    if not PYMUPDF_AVAILABLE:
        output.fail("PyMuPDF is not installed; PDF metadata cannot be extracted.")
        return output

    try:
        document = fitz.open(str(path))
    except Exception as exc:
        output.fail(f"PDF could not be opened: {exc}")
        return output

    try:
        output.add("Pages", document.page_count, source="PyMuPDF", value_type="integer")
        output.add("Encrypted", "yes" if document.needs_pass else "no", source="PyMuPDF")
        output.add("PDF version", getattr(document, "metadata", {}).get("format", ""), source="PyMuPDF")

        metadata = document.metadata or {}
        label_map = {
            "title": "Title",
            "author": "Author",
            "subject": "Subject",
            "keywords": "Keywords",
            "creator": "Creator",
            "producer": "Producer",
            "creationDate": "Creation date",
            "modDate": "Modification date",
            "trapped": "Trapped",
            "format": "Format",
            "encryption": "Encryption",
        }
        for key, label in label_map.items():
            value = metadata.get(key)
            if value:
                output.add(label, value, source="PyMuPDF metadata")

        for key, label in (("creationDate", "PDF creation date"), ("modDate", "PDF modification date")):
            raw = metadata.get(key)
            if raw:
                output.add_timestamp(
                    label,
                    pdf_date_to_iso(raw),
                    source="PDF metadata",
                    method="PyMuPDF metadata; PDF D: date normalised",
                    category="PDF",
                    confidence="Medium",
                )

        if document.needs_pass:
            output.warn("The PDF is encrypted; page content was not inspected and some metadata may be unavailable.")
        else:
            try:
                fonts = set()
                has_javascript = False
                for page_index in range(min(document.page_count, 50)):
                    page = document.load_page(page_index)
                    for font in page.get_fonts():
                        fonts.add(font[3] if len(font) > 3 else str(font))
                    text = page.get_text("text") or ""
                    if "javascript" in text.lower() or "launch" in text.lower():
                        has_javascript = True
                if fonts:
                    output.add("Embedded fonts (first pages)", ", ".join(sorted(fonts)[:25]), source="PyMuPDF page scan")
                if has_javascript:
                    output.warn(
                        "PDF text mentions JavaScript or launch actions. ForensiX does not execute PDF actions; "
                        "treat this as a heuristic observation only."
                    )
            except Exception as exc:
                output.warn(f"Limited page inspection failed: {exc}")

            try:
                embedded = document.embfile_names()
                output.add("Embedded files", ", ".join(embedded) if embedded else "none", source="PyMuPDF")
                if embedded:
                    output.warn("The PDF contains embedded files. They were listed, not extracted or executed.")
            except Exception:
                pass

        output.notes.append("PDF metadata is stored inside the document and can be edited; it is not proof of authorship.")
    finally:
        document.close()
    return output
