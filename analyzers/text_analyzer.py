"""Read-only text, log, CSV, JSON and XML inspection."""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import config
from analyzers.base import AnalysisOutput

TIMESTAMP_PATTERNS = (
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?\b"),
    re.compile(r"\b[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}\b"),
)
SEVERITY_PATTERN = re.compile(r"\b(ERROR|ERR|CRITICAL|FATAL|WARN(?:ING)?|FAIL(?:ED|URE)?|INFO|DEBUG|NOTICE)\b", re.IGNORECASE)

ENCODINGS = ("utf-8-sig", "utf-8", "utf-16", "cp1252", "latin-1")


def detect_encoding(sample: bytes) -> tuple[str, str]:
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", "BOM detected"
    if sample.startswith(b"\xff\xfe") or sample.startswith(b"\xfe\xff"):
        return "utf-16", "UTF-16 BOM detected"
    for encoding in ("utf-8", "cp1252"):
        try:
            sample.decode(encoding)
            return encoding, f"Valid {encoding} byte sequence in the inspected sample"
        except UnicodeDecodeError:
            continue
    return "latin-1", "Fallback single-byte decoding; encoding uncertain"


def read_text_safe(path: str | Path, max_bytes: int = config.MAX_PREVIEW_BYTES) -> tuple[str, str, bool]:
    """Return (text, encoding, truncated). Binary content is refused."""
    with open(path, "rb") as handle:
        sample = handle.read(min(max_bytes, 64 * 1024))
        handle.seek(0)
        if b"\x00" in sample[:4096] and not (sample.startswith(b"\xff\xfe") or sample.startswith(b"\xfe\xff")):
            raise ValueError("File contains NUL bytes and does not look like text.")
        encoding, _ = detect_encoding(sample)
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    text = data[:max_bytes].decode(encoding, errors="replace")
    return text, encoding, truncated


def analyze_text(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="text_analyzer", category="text")
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
        encoding, _reason = detect_encoding(file_path.open("rb").read(64 * 1024))
        text, encoding, truncated = read_text_safe(file_path)
    except (OSError, ValueError) as exc:
        output.fail(f"Text inspection failed: {exc}")
        return output

    output.add("Encoding (detected)", encoding, source="byte-sample detection", note="Encoding detection is heuristic.")
    output.add("Characters inspected", len(text), source="decoded text", value_type="integer")
    output.add("Scanned bytes", min(size, config.MAX_PREVIEW_BYTES), source="filesystem", value_type="integer")
    if truncated:
        output.warn("Only the first part of the file was inspected; counts below are lower bounds for the whole file.")

    lines = text.splitlines()
    output.add("Line count (inspected)", len(lines), source="decoded text", value_type="integer")
    output.add("Line endings", "CRLF" if "\r\n" in text else "LF" if "\n" in text else "none", source="decoded text")

    severity_counts = {"error": 0, "warning": 0, "info": 0, "debug": 0}
    for match in SEVERITY_PATTERN.finditer(text):
        token = match.group(1).upper()
        if token.startswith("ERR") or token in {"CRITICAL", "FATAL", "FAIL", "FAILED", "FAILURE"}:
            severity_counts["error"] += 1
        elif token.startswith("WARN"):
            severity_counts["warning"] += 1
        elif token == "INFO" or token == "NOTICE":
            severity_counts["info"] += 1
        elif token == "DEBUG":
            severity_counts["debug"] += 1
    output.add("ERROR/CRITICAL/FAIL tokens", severity_counts["error"], source="pattern scan", value_type="integer")
    output.add("WARN tokens", severity_counts["warning"], source="pattern scan", value_type="integer")
    output.add("INFO tokens", severity_counts["info"], source="pattern scan", value_type="integer")
    output.add("DEBUG tokens", severity_counts["debug"], source="pattern scan", value_type="integer")

    seen: set[str] = set()
    timestamp_examples = []
    for line_number, line in enumerate(lines[:200_000], start=1):
        for pattern in TIMESTAMP_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            value = match.group(0)
            if value in seen:
                break
            seen.add(value)
            timestamp_examples.append((value, line_number))
            output.add(
                f"Timestamp-like value (line {line_number})",
                value,
                source="regex pattern",
                note="Pattern match only — not a verified event time.",
            )
            if len(timestamp_examples) <= 25:
                output.add_timestamp(
                    f"Timestamp-like value at line {line_number}",
                    value,
                    source="text pattern scan",
                    method="Regex match; semantic meaning not verified",
                    category="Text / log",
                    confidence="Low",
                )
            break
        if len(timestamp_examples) >= 100:
            break
    if timestamp_examples:
        output.notes.append(
            f"{len(timestamp_examples)} timestamp-looking values were found. They are recorded as low-confidence "
            "observations, not confirmed event times."
        )
    else:
        output.notes.append("No timestamp-like patterns were detected in the inspected text.")

    lowered = text[:200_000].lower()
    if "<script" in lowered or "javascript:" in lowered:
        output.warn("Script-like content was found. The safe viewer escapes text and never executes it.")

    # Structured content detection (does not render or execute anything).
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            document = json.loads(stripped)
            output.add("JSON validity", "valid JSON", source="standard json parser")
            if isinstance(document, dict):
                output.add("JSON top-level keys", ", ".join(list(document.keys())[:50]), source="json parser")
            elif isinstance(document, list):
                output.add("JSON array length", len(document), source="json parser", value_type="integer")
        except json.JSONDecodeError as exc:
            output.add("JSON validity", f"invalid: {exc.msg} at line {exc.lineno}", source="json parser")
    elif stripped.startswith("<"):
        try:
            root = ET.fromstring(stripped[: 2 * 1024 * 1024])
            output.add("XML root element", root.tag, source="ElementTree")
            output.add("XML element count (sample)", sum(1 for _ in root.iter()), source="ElementTree", value_type="integer")
            output.notes.append("XML was parsed with external entity resolution disabled (standard ElementTree behaviour).")
        except ET.ParseError as exc:
            output.add("XML validity", f"invalid or truncated: {exc}", source="ElementTree")
    else:
        sample = "\n".join(lines[:25])
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            rows = list(csv.reader(io.StringIO(sample), dialect=dialect))[:10]
            if rows:
                output.add("Delimited text columns", len(rows[0]), source="csv sniffer", value_type="integer")
                output.add("Delimited text header", ", ".join(rows[0][:30]), source="csv sniffer")
                output.add("Delimited text sample rows", len(rows), source="csv sniffer", value_type="integer")
        except (csv.Error, StopIteration):
            pass

    if truncated:
        output.notes.append(f"Inspection cap: {config.MAX_PREVIEW_BYTES} bytes.")
    return output
