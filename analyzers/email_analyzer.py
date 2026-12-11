"""Read-only EML email examination using the standard library."""

from __future__ import annotations

from email import policy
from email.parser import BytesParser
from email.message import Message
from pathlib import Path

from analyzers.base import AnalysisOutput

HEADER_FIELDS = (
    "From", "To", "Cc", "Bcc", "Reply-To", "Return-Path", "Subject", "Date",
    "Message-ID", "In-Reply-To", "References", "X-Mailer", "X-Originating-IP",
    "Authentication-Results", "Received-SPF", "DKIM-Signature",
)
MAX_EMAIL_BYTES = 64 * 1024 * 1024


def _safe_header(message: Message, name: str) -> str:
    try:
        value = message.get(name)
        return str(value).strip() if value is not None else ""
    except Exception:
        return ""


def _attachment_info(part: Message, index: int) -> dict[str, object]:
    filename = ""
    try:
        filename = part.get_filename() or ""
    except Exception:
        filename = ""
    content_type = part.get_content_type()
    try:
        payload = part.get_payload(decode=True) or b""
        size = len(payload)
    except Exception:
        size = 0
    return {
        "index": index,
        "filename": filename or "(unnamed attachment)",
        "content_type": content_type,
        "size": size,
        "disposition": part.get_content_disposition() or "",
    }


def parse_email(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="email_analyzer", category="email")
    file_path = Path(path)
    try:
        size = file_path.stat().st_size
        if size > MAX_EMAIL_BYTES:
            output.fail(f"Email file is larger than the {MAX_EMAIL_BYTES // (1024 * 1024)} MiB inspection limit.")
            return output
        with file_path.open("rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
    except (OSError, Exception) as exc:
        output.fail(f"Email could not be parsed: {exc}")
        return output

    for field in HEADER_FIELDS:
        value = _safe_header(message, field)
        if value:
            if field in {"DKIM-Signature", "Authentication-Results"} and len(value) > 500:
                value = value[:500] + "… (truncated for display)"
            output.add(field, value, source="RFC 5322 header")

    received = []
    try:
        received = [str(item).strip() for item in message.get_all("Received", [])]
    except Exception:
        received = []
    if received:
        output.add("Received header count", len(received), source="RFC 5322 header", value_type="integer")
        for index, header in enumerate(received, start=1):
            display = header if len(header) <= 400 else header[:400] + "…"
            output.add(f"Received [{index}]", display, source="RFC 5322 header")
        output.notes.append("Received headers are ordered newest-first by convention; they can be forged and are not proof of delivery.")

    date_value = _safe_header(message, "Date")
    if date_value:
        output.add_timestamp(
            "Email Date header",
            date_value,
            source="Email header",
            method="RFC 5322 Date header parsed by the standard email library",
            category="Email",
            confidence="Medium",
        )
        output.notes.append("The Date header is supplied by the sender's system and is not independently verified.")

    # Body structure and attachments (metadata only – nothing is extracted here).
    try:
        body_plain = message.get_body(preferencelist=("plain",)) if hasattr(message, "get_body") else None
        body_html = message.get_body(preferencelist=("html",)) if hasattr(message, "get_body") else None
        output.add("Body content types", ", ".join(filter(None, [
            body_plain.get_content_type() if body_plain else "",
            body_html.get_content_type() if body_html else "",
        ])) or "(none detected)", source="MIME structure")
        if body_html is not None:
            output.warn("The message contains HTML content. ForensiX never renders email HTML as active content.")
    except Exception:
        pass

    attachments = []
    try:
        for index, part in enumerate(message.walk(), start=1):
            if part.is_multipart():
                continue
            disposition = part.get_content_disposition()
            filename = part.get_filename()
            if disposition == "attachment" or filename:
                attachments.append(_attachment_info(part, index))
    except Exception as exc:
        output.warn(f"Attachment enumeration was incomplete: {exc}")

    if attachments:
        output.add("Attachment count", len(attachments), source="MIME structure", value_type="integer")
        for attachment in attachments:
            output.add(
                f"Attachment: {attachment['filename']}",
                f"{attachment['content_type']}, {attachment['size']} bytes, disposition={attachment['disposition'] or 'unknown'}",
                source="MIME structure",
            )
        output.warn("Attachments were listed only. Extracting or opening them requires an explicit analyst action.")
    else:
        output.notes.append("No attachments were listed in the MIME structure.")
    output.attachments = attachments

    output.add("MIME type", message.get_content_type(), source="Header")
    output.notes.append("Email headers can be spoofed. A matching header does not prove the message is authentic.")
    return output


def extract_attachment(path: str | Path, index: int, destination_dir: str | Path) -> tuple[str, Path]:
    """Explicitly extract one attachment to a *new derivative* location.

    This function never touches the original EML.  The caller must record the
    derivative as separate evidence and state that it was extracted.
    """
    file_path = Path(path)
    with file_path.open("rb") as handle:
        message = BytesParser(policy=policy.default).parse(handle)
    parts = []
    for part_index, part in enumerate(message.walk(), start=1):
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename():
            parts.append((part_index, part))
    selected = next((part for part_index, part in parts if part_index == index), None)
    if selected is None:
        raise ValueError("Attachment index not found.")

    from core.evidence_manager import sanitize_filename

    filename = sanitize_filename(selected.get_filename() or f"attachment_{index}.bin", "attachment.bin")
    target_dir = Path(destination_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / filename
    counter = 1
    while target.exists():
        target = target_dir / f"{Path(filename).stem}_{counter}{Path(filename).suffix}"
        counter += 1
    payload = selected.get_payload(decode=True) or b""
    target.write_bytes(payload)
    return filename, target
