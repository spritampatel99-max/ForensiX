"""Microsoft Office (OOXML) metadata extraction without executing content.

The ``docProps`` parts of DOCX/XLSX/PPTX are read directly from the ZIP
container.  This avoids loading the whole document through a rendering library,
does not evaluate macros and keeps the attack surface small.  The optional
python-docx / openpyxl / python-pptx libraries are therefore not required.
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from xml.etree import ElementTree

from analyzers.base import AnalysisOutput

CORE_PART = "docProps/core.xml"
APP_PART = "docProps/app.xml"

CORE_FIELDS = {
    "{http://purl.org/dc/elements/1.1/}title": "Title",
    "{http://purl.org/dc/elements/1.1/}creator": "Author",
    "{http://purl.org/dc/elements/1.1/}subject": "Subject",
    "{http://purl.org/dc/elements/1.1/}description": "Description",
    "{http://purl.org/dc/elements/1.1/}language": "Language",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy": "Last modified by",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}keywords": "Keywords",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}category": "Category",
    "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}contentStatus": "Content status",
    "{http://purl.org/dc/terms/}created": "Creation date",
    "{http://purl.org/dc/terms/}modified": "Modification date",
}

APP_FIELDS = {
    "Application": "Application",
    "AppVersion": "Application version",
    "Company": "Company",
    "Manager": "Manager",
    "Pages": "Pages",
    "Words": "Words",
    "Characters": "Characters",
    "Slides": "Slides",
    "Worksheets": "Worksheets",
    "Template": "Template",
    "TotalTime": "Total editing time (minutes)",
}


def _read_xml(archive: zipfile.ZipFile, name: str, output: AnalysisOutput) -> ElementTree.Element | None:
    try:
        with archive.open(name) as handle:
            data = handle.read(2 * 1024 * 1024)  # metadata parts are small
        return ElementTree.fromstring(data)
    except KeyError:
        return None
    except (ElementTree.ParseError, OSError, RuntimeError) as exc:
        output.warn(f"Could not parse {name}: {exc}")
        return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def analyze_office(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="document_analyzer", category="office")
    file_path = Path(path)
    extension = file_path.suffix.lower()
    try:
        archive = zipfile.ZipFile(file_path)
    except zipfile.BadZipFile:
        output.fail("This file is not a valid Office Open XML container (bad ZIP structure).")
        return output
    except (OSError, RuntimeError) as exc:
        output.fail(f"Office document could not be opened: {exc}")
        return output

    with archive:
        names = set(archive.namelist())
        output.add("Container entries", len(names), source="ZIP central directory", value_type="integer")

        if "word/document.xml" in names:
            output.add("Document type", "DOCX word-processing document", source="ZIP content")
        elif "xl/workbook.xml" in names:
            output.add("Document type", "XLSX spreadsheet", source="ZIP content")
        elif "ppt/presentation.xml" in names:
            output.add("Document type", "PPTX presentation", source="ZIP content")
        else:
            output.warn("ZIP container does not contain the expected Office parts.")

        core = _read_xml(archive, CORE_PART, output)
        if core is None:
            output.notes.append("No core properties part (docProps/core.xml) is present.")
        else:
            for element in core:
                label = CORE_FIELDS.get(element.tag)
                if not label:
                    continue
                text = (element.text or "").strip()
                if not text:
                    continue
                output.add(label, text, source="OOXML core properties")
                if label in {"Creation date", "Modification date"}:
                    output.add_timestamp(
                        f"Office {label.lower()}",
                        text,
                        source="OOXML core properties",
                        method="Direct XML read of docProps/core.xml",
                        category="Office document",
                        confidence="Medium",
                    )

        app = _read_xml(archive, APP_PART, output)
        if app is not None:
            for element in app:
                label = APP_FIELDS.get(_local(element.tag))
                if not label:
                    continue
                text = (element.text or "").strip()
                if text:
                    output.add(label, text, source="OOXML application properties")

        # Macro indicators: macro-enabled extensions or a VBA project part.
        macro_parts = [name for name in names if name.lower().endswith("vbaproject.bin")]
        if macro_parts:
            output.warn("The document contains a VBA project (macros). ForensiX does not execute macros.")
            output.add("Macro project present", "yes", source="ZIP listing")
        if extension in {".docm", ".xlsm", ".pptm"}:
            output.warn("Macro-enabled file extension. Do not open this document outside a controlled environment.")
        if any(name.lower().endswith("embeddings/oleobject1.bin") for name in names):
            output.add("Embedded OLE object", "present", source="ZIP listing")
            output.warn("Embedded OLE content is present but was not opened or executed.")

        # Lightweight structural counts (no content rendering).
        try:
            if "word/document.xml" in names:
                root = _read_xml(archive, "word/document.xml", output)
                if root is not None:
                    paragraphs = sum(1 for element in root.iter() if _local(element.tag) == "p")
                    output.add("Paragraph count", paragraphs, source="word/document.xml", value_type="integer")
            if "xl/workbook.xml" in names:
                root = _read_xml(archive, "xl/workbook.xml", output)
                if root is not None:
                    sheets = [element.get("name") for element in root.iter() if _local(element.tag) == "sheet"]
                    output.add("Sheet names", ", ".join(name for name in sheets if name), source="xl/workbook.xml")
            if "ppt/presentation.xml" in names:
                root = _read_xml(archive, "ppt/presentation.xml", output)
                if root is not None:
                    slides = sum(1 for element in root.iter() if _local(element.tag) == "sldId")
                    output.add("Slide count", slides, source="ppt/presentation.xml", value_type="integer")
        except Exception as exc:
            output.warn(f"Structural inspection was partially unavailable: {exc}")

    output.notes.append("Office metadata is self-reported and editable; author fields do not prove who created the file.")
    return output
