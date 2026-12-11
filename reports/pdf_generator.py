"""PDF report generation with ReportLab (professional print layout)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageTemplate,
    Paragraph,
    PageBreak,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

import config
from reports.report_builder import manifest_lines

NAVY = colors.HexColor("#16202b")
ACCENT = colors.HexColor("#0b6e99")
MUTED = colors.HexColor("#5b6b7c")
LINE = colors.HexColor("#d8e0e8")
SOFT = colors.HexColor("#e8f3f8")
WARN_SOFT = colors.HexColor("#fff4dc")
BAD_SOFT = colors.HexColor("#fbe9e9")


class ForensiXDocTemplate(BaseDocTemplate):
    def __init__(self, filename: str, **kwargs):
        super().__init__(filename, **kwargs)
        frame = Frame(
            self.leftMargin, self.bottomMargin, self.width, self.height, id="normal",
            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
        )
        self.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=self._footer)])
        self.report_label = ""

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.5)
        canvas.line(doc.leftMargin, 16 * mm, A4[0] - doc.rightMargin, 16 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(doc.leftMargin, 11 * mm, f"{config.APP_NAME} v{config.VERSION} · Digital forensics report")
        if self.report_label:
            canvas.drawCentredString(A4[0] / 2, 11 * mm, self.report_label)
        canvas.drawRightString(A4[0] - doc.rightMargin, 11 * mm, f"Page {doc.page}")
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            style_name = flowable.style.name
            if style_name in {"FXH1", "FXH2"}:
                text = flowable.getPlainText()
                level = 0 if style_name == "FXH1" else 1
                key = f"h{level}-{self.seq.nextf('toc')}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=level, closed=False)
                self.notify("TOCEntry", (level, text, self.page, key))


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "FXTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=22,
            leading=27, textColor=NAVY, alignment=TA_LEFT, spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "FXSubtitle", parent=base["Normal"], fontName="Helvetica", fontSize=10.5,
            leading=15, textColor=MUTED,
        ),
        "h1": ParagraphStyle(
            "FXH1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=14,
            leading=18, textColor=ACCENT, spaceBefore=16, spaceAfter=7,
        ),
        "h2": ParagraphStyle(
            "FXH2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10.8,
            leading=14, textColor=NAVY, spaceBefore=11, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "FXBody", parent=base["BodyText"], fontName="Helvetica", fontSize=8.9,
            leading=12.4, textColor=colors.HexColor("#1c2733"), spaceAfter=5,
        ),
        "small": ParagraphStyle(
            "FXSmall", parent=base["BodyText"], fontName="Helvetica", fontSize=7.4,
            leading=10, textColor=MUTED, spaceAfter=3,
        ),
        "mono": ParagraphStyle(
            "FXMono", parent=base["Code"], fontName="Courier", fontSize=7.2,
            leading=9.6, textColor=colors.HexColor("#22303d"), spaceAfter=1,
        ),
        "cell": ParagraphStyle(
            "FXCell", parent=base["BodyText"], fontName="Helvetica", fontSize=7.1,
            leading=9.2, spaceAfter=0,
        ),
        "cell_head": ParagraphStyle(
            "FXCellHead", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.1,
            leading=9.2, textColor=NAVY, spaceAfter=0,
        ),
        "banner": ParagraphStyle(
            "FXBanner", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=9,
            leading=12, textColor=colors.white, alignment=TA_CENTER,
        ),
    }


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "—")).replace("\n", "<br/>"), style)


def _kv_table(rows: list[tuple[str, Any]], styles: dict) -> Table:
    data = [[_p(key, styles["cell_head"]), _p(value, styles["cell"])] for key, value in rows]
    table = Table(data, colWidths=[52 * mm, None])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (0, -1), SOFT),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _data_table(
    headers: list[str],
    rows: list[list[Any]],
    styles: dict,
    col_widths: list[float] | None = None,
) -> Table:
    data = [[_p(header, styles["cell_head"]) for header in headers]]
    for row in rows:
        data.append([_p(value, styles["cell"]) for value in row])
    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, LINE),
                ("BACKGROUND", (0, 0), (-1, 0), SOFT),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2.4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafcfe")]),
            ]
        )
    )
    return table


def _callout(text: str, styles: dict, background=SOFT, border=ACCENT) -> Table:
    table = Table([[_p(text, styles["body"])]], colWidths=[None])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), background),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, border),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return table


def write_pdf_report(data: dict[str, Any], output_path: str | Path) -> dict[str, Any]:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    styles = _styles()
    doc = ForensiXDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=17 * mm,
        rightMargin=17 * mm,
        topMargin=17 * mm,
        bottomMargin=22 * mm,
        title=data["report_title"],
        author=data["analyst"].get("name") or "ForensiX",
        subject=f"Forensic investigation report {data['case']['case_number']}",
        creator=f"ForensiX {config.VERSION}",
    )
    doc.report_label = data["report_reference"]
    story: list[Any] = []

    is_demo = data["case"].get("is_demo") or any(item.get("is_demo") for item in data["evidence"])
    if is_demo:
        banner = Table([[_p("DEMONSTRATION DATA — NOT A REAL INVESTIGATION", styles["banner"])]], colWidths=[None])
        banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#7a1f1f"))]))
        story.append(banner)
        story.append(Spacer(1, 6 * mm))

    story.append(Paragraph("FORENSIX · DIGITAL FORENSICS INVESTIGATION TOOLKIT", styles["small"]))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(escape(data["report_title"]), styles["title"]))
    story.append(
        Paragraph(
            f"Report reference <b>{escape(data['report_reference'])}</b><br/>"
            f"Generated {escape(data['generated_at_display'])} ({escape(data['timezone'])})<br/>"
            f"{escape(data['app']['name'])} v{escape(data['app']['version'])}",
            styles["subtitle"],
        )
    )
    story.append(Spacer(1, 6 * mm))
    story.append(
        _callout(
            "This report records observations produced by ForensiX from imported evidence and "
            "analyst-authored notes. It is not a certified forensic system and is not, by itself, "
            "proof of authenticity or legal admissibility. Automatically extracted facts and analyst "
            "interpretations are separated in the sections below.",
            styles,
        )
    )
    story.append(Spacer(1, 6 * mm))

    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle("TOC1", fontName="Helvetica-Bold", fontSize=9, leading=13, leftIndent=0, textColor=NAVY),
        ParagraphStyle("TOC2", fontName="Helvetica", fontSize=8, leading=11, leftIndent=12, textColor=MUTED),
    ]
    story.append(Paragraph("Contents", styles["h1"]))
    story.append(toc)
    story.append(PageBreak())

    def h1(text: str) -> None:
        story.append(Paragraph(escape(text), styles["h1"]))

    def h2(text: str) -> None:
        story.append(Paragraph(escape(text), styles["h2"]))

    def body(text: str) -> None:
        story.append(Paragraph(escape(text).replace("\n", "<br/>"), styles["body"]))

    case = data["case"]
    h1("1. Case information")
    story.append(
        _kv_table(
            [
                ("Case number", case["case_number"]),
                ("Case title", case["title"]),
                ("Status", case["status"]),
                ("Priority", case["priority"]),
                ("Reference number", case["reference_number"] or "—"),
                ("Created (UTC)", case["created_at_utc"] or "—"),
                ("Investigation start (UTC)", case["investigation_start_utc"] or "not recorded"),
                ("Tags", case["tags"] or "—"),
            ],
            styles,
        )
    )
    if case.get("description"):
        story.append(Spacer(1, 3 * mm))
        body(case["description"])

    h1("2. Investigator information")
    story.append(
        _kv_table(
            [
                ("Investigator", data["analyst"].get("name") or "not recorded"),
                ("Organization", data["analyst"].get("organization") or "not recorded"),
                ("Report generated by", data.get("generated_by") or "operator"),
            ],
            styles,
        )
    )

    h1("3. Investigation scope and objectives")
    body("Scope. " + (data["scope_text"] or "Scope was not entered for this report."))
    body("Objectives. " + (data["objectives_text"] or "Objectives were not entered for this report."))

    h1("4. Evidence inventory")
    story.append(
        _data_table(
            ["Evidence", "Filename", "Format", "Size", "Imported (UTC)", "Verification"],
            [
                [
                    item["evidence_number"], item["original_filename"], item["detected_format"],
                    item["size_human"], item["imported_at_utc"], item["verification_status"],
                ]
                for item in data["evidence"]
            ],
            styles,
            [20 * mm, 46 * mm, 34 * mm, 17 * mm, 38 * mm, 20 * mm],
        )
    )

    h1("5. Acquisition and import methodology")
    body(
        "Evidence was imported through the ForensiX evidence vault workflow. Each source file was "
        "fingerprinted, hashed with SHA-256, copied in streaming mode into the case vault, and the stored "
        "copy was hashed again. Import and verification status are recorded per item. The result is a "
        "file-level copy, not a forensic disk image: it does not capture deleted data, slack space, raw "
        "sectors or every filesystem attribute. Original source files were opened read-only."
    )

    h1("6. Hashing methodology")
    body(
        "SHA-256 is the primary integrity algorithm; SHA-512 is optional. MD5 and SHA-1 are labelled "
        "legacy-only and are not treated as strong integrity assurance. Files are read in fixed-size "
        "chunks, and a file that changes size or modification time during hashing is flagged rather "
        "than silently trusted."
    )

    h1("7. Evidence integrity verification")
    story.append(
        _data_table(
            ["Evidence", "Recorded SHA-256", "Status", "Notes"],
            [
                [
                    item["evidence_number"], Paragraph(escape(item["sha256"]), styles["mono"]),
                    item["verification_status"], item["acquisition_notes"] or "—",
                ]
                for item in data["evidence"]
            ],
            styles,
            [20 * mm, 74 * mm, 22 * mm, 59 * mm],
        )
    )
    verification = data["custody_verification"]
    if verification.get("valid"):
        body(f"Custody hash chain verified across {verification.get('checked', 0)} events.")
    else:
        body("CUSTODY CHAIN VERIFICATION FAILED: " + "; ".join(verification.get("errors", [])))

    h1("8. File identification findings")
    story.append(
        _data_table(
            ["Evidence", "Extension", "Detected format", "MIME type", "SHA-256"],
            [
                [
                    item["evidence_number"], item["extension"] or "(none)", item["detected_format"],
                    item["mime_type"], Paragraph(escape(item["sha256"]), styles["mono"]),
                ]
                for item in data["evidence"]
            ],
            styles,
            [18 * mm, 16 * mm, 48 * mm, 40 * mm, 53 * mm],
        )
    )

    if data["include_metadata"]:
        h1("9. Metadata findings")
        body(
            "The fields below were extracted automatically. Each field records the component or source "
            "it came from. Metadata is self-reported by file formats and can be edited or forged."
        )
        for item in data["evidence"]:
            h2(f"{item['evidence_number']} — {item['original_filename']}")
            if item["analysis_issues"]:
                story.append(
                    _callout(
                        "Analysis issues: " + " | ".join(issue["value"] for issue in item["analysis_issues"]),
                        styles,
                        WARN_SOFT,
                        colors.HexColor("#8a5a00"),
                    )
                )
                story.append(Spacer(1, 2 * mm))
            for category, records in item["metadata"].items():
                if category == "identification":
                    continue
                h2(category.replace("_", " ").title())
                story.append(
                    _data_table(
                        ["Field", "Value", "Source"],
                        [[record["key"], record["value"], record["source"]] for record in records[:250]],
                        styles,
                        [48 * mm, 88 * mm, 39 * mm],
                    )
                )
                if len(records) > 250:
                    body(f"{len(records) - 250} additional fields are available in the JSON export.")

    if data["include_timeline"]:
        h1("10. Timeline findings")
        body(
            "Times are normalised to UTC. The original value and quality flag are preserved; naive "
            "timestamps were not assigned an invented timezone. Pattern-derived timestamps carry low confidence."
        )
        timeline_rows = data["timeline"][:2000]
        story.append(
            _data_table(
                ["UTC", "Original", "Quality", "Category", "Description", "Source", "Confidence"],
                [
                    [
                        event["timestamp_utc"], event["original_timestamp"], event["timestamp_quality"],
                        event["category"], event["description"], event["source"], event["confidence"],
                    ]
                    for event in timeline_rows
                ],
                styles,
                [30 * mm, 27 * mm, 14 * mm, 19 * mm, 50 * mm, 24 * mm, 12 * mm],
            )
        )
        if len(data["timeline"]) > len(timeline_rows):
            body(f"{len(data['timeline']) - len(timeline_rows)} further events are available in the CSV/JSON export.")

    if data["include_duplicates"]:
        h1("11. Duplicate analysis")
        body(
            "Duplicate groups are formed from identical SHA-256 values. Identical content does not prove "
            "identical provenance. ForensiX does not delete duplicates automatically."
        )
        story.append(
            _data_table(
                ["SHA-256", "Size", "Copies", "Evidence"],
                [
                    [
                        Paragraph(escape(group["sha256"]), styles["mono"]), group["size"], group["count"],
                        ", ".join(entry["evidence_number"] for entry in group["items"]),
                    ]
                    for group in data["duplicates"]
                ],
                styles,
                [78 * mm, 18 * mm, 15 * mm, 64 * mm],
            )
        )

    if data["include_custody"]:
        h1("12. Chain of custody")
        body(
            "Each event hash covers its canonical fields plus the previous event hash. This detects "
            "modification of stored events; it does not make a local SQLite database tamper-proof."
        )
        custody_rows = data["custody"][:1000]
        story.append(
            _data_table(
                ["#", "Occurred (UTC)", "Event", "Description", "Operator", "Event hash"],
                [
                    [
                        str(event["event_id"]), event["occurred_at_utc"], event["event_type"],
                        event["description"], event["operator"], event["event_hash"][:28] + "…",
                    ]
                    for event in custody_rows
                ],
                styles,
                [9 * mm, 28 * mm, 27 * mm, 62 * mm, 22 * mm, 27 * mm],
            )
        )
        if len(data["custody"]) > len(custody_rows):
            body(f"{len(data['custody']) - len(custody_rows)} further custody events are available in the custody export.")

    if data["include_notes"]:
        h1("13. Analyst observations and notes")
        body(
            "The entries below are analyst-authored. They are interpretations, hypotheses or conclusions "
            "and are not automatically extracted facts."
        )
        found_notes = False
        for owner, note_list in data["notes"].items():
            for note in note_list:
                found_notes = True
                note_block = [
                    Paragraph(escape(note["title"]), styles["h2"]),
                    Paragraph(
                        escape(
                            f"{note['category']} · {note['author'] or 'unattributed'} · {note['created_at_utc']}"
                        ),
                        styles["small"],
                    ),
                    _p(note["description"], styles["body"]),
                ]
                if note["references"]:
                    note_block.append(_p("References: " + note["references"], styles["small"]))
                note_block.append(Spacer(1, 3 * mm))
                story.append(KeepTogether(note_block[:4]))
                if len(note_block) > 4:
                    story.extend(note_block[4:])
        if not found_notes:
            body("No report-eligible analyst notes were recorded.")

    h1("14. Limitations")
    for limitation in data["limitations"]:
        story.append(_p("• " + limitation, styles["body"]))

    h1("15. Technical environment")
    story.append(
        _kv_table(
            [
                ("Application", f"{data['app']['name']} {data['app']['version']} ({data['app']['release_date']})"),
                ("Python", data["app"]["python"]),
                ("Operating system", data["app"]["platform"]),
                ("Database", "SQLite (local, foreign keys enforced)"),
                ("Display timezone", data["timezone"]),
            ],
            styles,
        )
    )

    h1("16. Conclusion")
    body(
        data["conclusion_text"]
        or "No analyst conclusion was entered for this report. The observations above are provided "
        "without an interpretive conclusion."
    )

    h1("17. Appendices")
    h2("Appendix A — Analysis jobs")
    story.append(
        _data_table(
            ["Type", "Status", "Started (UTC)", "Completed (UTC)", "Error"],
            [
                [
                    job["job_type"], job["status"], job["started_at_utc"] or "—",
                    job["completed_at_utc"] or "—", job["error"] or "—",
                ]
                for job in data["analysis_jobs"]
            ],
            styles,
            [34 * mm, 20 * mm, 38 * mm, 38 * mm, 45 * mm],
        )
    )

    if data["include_manifest"]:
        h2("Appendix B — SHA-256 hash manifest")
        for line in manifest_lines(data["evidence"]):
            story.append(Paragraph(escape(line), styles["mono"]))

    h2("Appendix C — Audit chain status")
    audit = data["audit_verification"]
    if audit.get("valid"):
        body(f"Audit hash chain verified across {audit.get('checked', 0)} audit events.")
    else:
        body("AUDIT CHAIN VERIFICATION FAILED: " + "; ".join(audit.get("errors", [])))

    story.append(Spacer(1, 8 * mm))
    story.append(
        _callout(
            data["disclaimer"]
            + " Report generated by ForensiX v"
            + config.VERSION
            + " at "
            + data["generated_at_utc"]
            + " UTC.",
            styles,
            WARN_SOFT,
            colors.HexColor("#8a5a00"),
        )
    )

    doc.multiBuild(story)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"path": path, "sha256": digest, "size_bytes": path.stat().st_size, "format": "pdf"}
