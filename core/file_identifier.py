"""Signature-based file identification.

Extensions and MIME guesses are easy to fake, so ForensiX looks at the bytes
first.  The signature table below is intentionally small, documented and
honest about its limits: unknown files are reported as unknown rather than
guessed.

No identified file is ever opened or executed by this module – only a small
header (and, for ZIP containers, the central directory names) is read.
"""

from __future__ import annotations

import json
import mimetypes
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

HEADER_BYTES = 4096


@dataclass(frozen=True)
class Signature:
    format_name: str
    mime_type: str
    extensions: tuple[str, ...]
    magic: bytes
    offset: int = 0
    description: str = ""
    family: str = ""


# Documented signature database (offset, magic, format, expected extensions).
SIGNATURES: tuple[Signature, ...] = (
    Signature("JPEG image", "image/jpeg", (".jpg", ".jpeg", ".jpe"), b"\xff\xd8\xff", 0, "JPEG SOI marker", "image"),
    Signature("PNG image", "image/png", (".png",), b"\x89PNG\r\n\x1a\n", 0, "PNG 8-byte signature", "image"),
    Signature("GIF image", "image/gif", (".gif",), b"GIF87a", 0, "GIF87a header", "image"),
    Signature("GIF image", "image/gif", (".gif",), b"GIF89a", 0, "GIF89a header", "image"),
    Signature("BMP image", "image/bmp", (".bmp",), b"BM", 0, "Windows bitmap", "image"),
    Signature("TIFF image", "image/tiff", (".tif", ".tiff"), b"II*\x00", 0, "Little-endian TIFF", "image"),
    Signature("TIFF image", "image/tiff", (".tif", ".tiff"), b"MM\x00*", 0, "Big-endian TIFF", "image"),
    Signature("WebP image", "image/webp", (".webp",), b"RIFF", 0, "RIFF container (WebP check follows)", "image"),
    Signature("ICO icon", "image/x-icon", (".ico",), b"\x00\x00\x01\x00", 0, "Windows icon", "image"),
    Signature("PDF document", "application/pdf", (".pdf",), b"%PDF-", 0, "PDF header", "document"),
    Signature("ZIP archive", "application/zip", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"), b"PK\x03\x04", 0, "ZIP local file header", "archive"),
    Signature("ZIP archive (empty)", "application/zip", (".zip",), b"PK\x05\x06", 0, "Empty ZIP end-of-central-directory", "archive"),
    Signature("GZIP archive", "application/gzip", (".gz", ".tgz"), b"\x1f\x8b", 0, "GZIP header", "archive"),
    Signature("7-Zip archive", "application/x-7z-compressed", (".7z",), b"7z\xbc\xaf\x27\x1c", 0, "7z signature", "archive"),
    Signature("RAR archive", "application/vnd.rar", (".rar",), b"Rar!\x1a\x07", 0, "RAR signature", "archive"),
    Signature("SQLite database", "application/vnd.sqlite3", (".sqlite", ".sqlite3", ".db"), b"SQLite format 3\x00", 0, "SQLite 3 header", "database"),
    Signature("Windows registry hive", "application/octet-stream", (".hive", ".dat", ""), b"regf", 0, "Registry hive header", "database"),
    Signature("Windows Event Log", "application/octet-stream", (".evtx",), b"ElfFile\x00", 0, "EVTX file header", "database"),
    Signature("Windows Prefetch", "application/octet-stream", (".pf",), b"SCCA", 4, "Prefetch SCCA signature", "database"),
    Signature("OLE compound document", "application/x-ole-storage", (".doc", ".xls", ".ppt", ".msg"), b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "Legacy Microsoft compound file", "document"),
    Signature("Windows executable", "application/vnd.microsoft.portable-executable", (".exe", ".dll", ".sys"), b"MZ", 0, "DOS/PE header", "executable"),
    Signature("ELF binary", "application/x-elf", (".elf", ".so", ""), b"\x7fELF", 0, "ELF header", "executable"),
    Signature("MP3 audio", "audio/mpeg", (".mp3",), b"ID3", 0, "ID3 tag", "media"),
    Signature("MP4 media", "video/mp4", (".mp4", ".m4a", ".mov"), b"ftyp", 4, "ISO base media box", "media"),
    Signature("WAV audio", "audio/wav", (".wav",), b"RIFF", 0, "RIFF container", "media"),
    Signature("Java class", "application/java-vm", (".class",), b"\xca\xfe\xba\xbe", 0, "Java class magic", "executable"),
    Signature("ENCRYPTED PGP", "application/pgp-encrypted", (".pgp", ".gpg"), b"\x85\x01", 0, "PGP symmetric packet (possible)", "other"),
)

# Extension -> family for mismatch checks. Extensions not listed are simply
# "unknown expectation" and never produce a false alarm.
EXTENSION_FAMILIES = {
    **{ext: "image" for ext in (".jpg", ".jpeg", ".jpe", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".ico")},
    **{ext: "document" for ext in (".pdf", ".docx", ".doc", ".odt", ".rtf")},
    **{ext: "spreadsheet" for ext in (".xlsx", ".xls", ".csv", ".ods")},
    **{ext: "presentation" for ext in (".pptx", ".ppt", ".odp")},
    **{ext: "archive" for ext in (".zip", ".gz", ".7z", ".rar", ".tar")},
    **{ext: "database" for ext in (".sqlite", ".sqlite3", ".db")},
    **{ext: "executable" for ext in (".exe", ".dll", ".sys", ".elf", ".class")},
    **{ext: "email" for ext in (".eml", ".msg")},
    **{ext: "text" for ext in (".txt", ".log", ".md", ".ini", ".cfg", ".xml", ".json", ".html", ".htm", ".csv", ".tsv")},
    **{ext: "media" for ext in (".mp3", ".mp4", ".wav", ".m4a", ".mov")},
}

# Families that are acceptable for a container that reports itself as ZIP.
ZIP_CONTAINER_EXTENSIONS = {
    ".docx": "DOCX (Office Open XML document)",
    ".xlsx": "XLSX (Office Open XML spreadsheet)",
    ".pptx": "PPTX (Office Open XML presentation)",
    ".jar": "JAR (Java archive)",
    ".apk": "APK (Android package)",
}

# Formats whose detected family can legitimately differ from an extension
# family because the file is text with a structured extension.
TEXT_FORMAT_FAMILY = "text"


@dataclass
class Identification:
    path: str
    extension: str = ""
    detected_format: str = "Unknown / unrecognised"
    mime_type: str = "application/octet-stream"
    signature_hex: str = ""
    signature_method: str = "No matching signature in the ForensiX table"
    confidence: str = "Low"
    expected_extensions: list[str] = field(default_factory=list)
    extension_family: str = ""
    detected_family: str = ""
    mismatch: bool = False
    warning: str = ""
    details: list[str] = field(default_factory=list)
    error: str = ""
    size_bytes: int = 0

    @property
    def is_unknown(self) -> bool:
        return self.detected_format.startswith("Unknown")


def read_header(path: str | Path, size: int = HEADER_BYTES) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(size)


def hex_dump(data: bytes, offset: int = 0, width: int = 16, max_bytes: int = 256) -> str:
    """Classic hex + ASCII dump for the first ``max_bytes`` bytes."""
    data = data[:max_bytes]
    lines = []
    for index in range(0, len(data), width):
        chunk = data[index:index + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        text_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset + index:08x}  {hex_part:<{width * 3}} |{text_part}|")
    return "\n".join(lines)


def _zip_type(path: Path, result: Identification) -> None:
    """Inspect central-directory names only – nothing is extracted."""
    extension = result.extension.lower()
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "word/document.xml" in names:
                result.detected_format = "DOCX (Office Open XML document)"
                result.mime_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                result.confidence = "High"
                result.details.append("ZIP container contains word/document.xml")
            elif "xl/workbook.xml" in names:
                result.detected_format = "XLSX (Office Open XML spreadsheet)"
                result.mime_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                result.confidence = "High"
                result.details.append("ZIP container contains xl/workbook.xml")
            elif "ppt/presentation.xml" in names:
                result.detected_format = "PPTX (Office Open XML presentation)"
                result.mime_type = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                result.confidence = "High"
                result.details.append("ZIP container contains ppt/presentation.xml")
            elif extension in ZIP_CONTAINER_EXTENSIONS:
                result.detected_format = ZIP_CONTAINER_EXTENSIONS[extension] + " (unconfirmed)"
                result.confidence = "Medium"
                result.details.append("ZIP header present but expected Office content was not found.")
            else:
                result.detected_format = "ZIP archive"
                result.confidence = "High"
            result.details.append(f"ZIP entries listed: {len(names)} (listing only, nothing extracted)")
    except zipfile.BadZipFile:
        result.details.append("File begins like a ZIP archive but is malformed.")
        result.confidence = "Medium"
    except (OSError, RuntimeError) as exc:
        result.details.append(f"ZIP inspection failed: {exc}")
        result.confidence = "Low"


def _looks_like_text(data: bytes) -> tuple[bool, str]:
    if not data:
        return True, "text"
    if b"\x00" in data[:512]:
        return False, "binary"
    printable = sum(1 for b in data if 9 <= b <= 13 or 32 <= b < 127)
    ratio = printable / len(data)
    return ratio > 0.85, "text" if ratio > 0.85 else "binary"


def _text_subtype(data: bytes) -> tuple[str, str, str]:
    try:
        text = data.decode("utf-8", errors="strict").lstrip("\ufeff \t\r\n")
    except UnicodeDecodeError:
        try:
            text = data.decode("cp1252", errors="strict").lstrip()
        except UnicodeDecodeError:
            return "Text (encoding uncertain)", "text/plain", "Medium"
    lowered = text[:2048].lower()
    if lowered.startswith("<?xml"):
        return "XML document", "application/xml", "High"
    if re.match(r"^<(!doctype html|html)", lowered):
        return "HTML document", "text/html", "High"
    if text.startswith("{") or text.startswith("["):
        try:
            json.loads(text)
            return "JSON document", "application/json", "High"
        except json.JSONDecodeError:
            return "Text (JSON-like but not valid JSON)", "text/plain", "Low"
    first_line = text.splitlines()[0] if text else ""
    if "," in first_line and (first_line.count(",") >= 2 or ";" in first_line):
        return "Delimited text (CSV-like)", "text/csv", "Medium"
    return "Plain text", "text/plain", "Medium"


def identify_file(path: str | Path, filename_extension: str | None = None) -> Identification:
    file_path = Path(path)
    extension = (filename_extension if filename_extension is not None else file_path.suffix).lower()
    result = Identification(path=str(file_path), extension=extension, extension_family=EXTENSION_FAMILIES.get(extension, ""))
    try:
        result.size_bytes = file_path.stat().st_size
        header = read_header(file_path)
    except PermissionError:
        result.error = "Permission denied while reading the file header."
        return result
    except OSError as exc:
        result.error = f"Could not read file header: {exc}"
        return result

    result.signature_hex = " ".join(f"{b:02x}" for b in header[:32])
    matched = False

    for signature in SIGNATURES:
        segment = header[signature.offset:signature.offset + len(signature.magic)]
        if segment != signature.magic:
            continue
        # RIFF requires a secondary form identifier.
        if signature.format_name.startswith("WebP") and header[8:12] != b"WEBP":
            continue
        if signature.format_name == "WAV audio" and header[8:12] != b"WAVE":
            continue
        if signature.format_name == "ZIP archive" and signature.magic == b"PK\x03\x04":
            _zip_type(file_path, result)
        else:
            result.detected_format = signature.format_name
            result.mime_type = signature.mime_type
            result.confidence = "High"
        result.detected_family = signature.family
        result.signature_method = f"Magic bytes at offset {signature.offset}: {signature.description}"
        matched = True
        break

    if not matched:
        is_text, _kind = _looks_like_text(header)
        detected, mime, confidence = _text_subtype(header)
        result.detected_format = detected
        result.mime_type = mime
        result.confidence = confidence
        result.detected_family = "text" if is_text else ""
        result.signature_method = "No known binary signature; evaluated as text" if is_text else "No matching signature in the ForensiX table"

    # Extension / MIME cross-check
    guessed_mime, _ = mimetypes.guess_type(f"file{extension}") if extension else (None, None)
    if guessed_mime and result.mime_type == "application/octet-stream":
        result.mime_type = guessed_mime

    if result.detected_family and result.extension_family:
        compatible = result.detected_family == result.extension_family
        # Office files are ZIP containers, CSV/JSON/XML are text.
        if result.extension in ZIP_CONTAINER_EXTENSIONS and result.detected_family == "archive":
            compatible = True
        if result.extension_family == "spreadsheet" and result.detected_family in {"archive", "text"}:
            compatible = True
        if result.extension_family == "document" and result.detected_family in {"archive", "text"}:
            compatible = True
        if result.extension_family == "presentation" and result.detected_family == "archive":
            compatible = True
        if result.extension_family == "email" and result.detected_family == "text":
            compatible = True
        if result.extension_family == "text" and result.detected_family == "text":
            compatible = True
        if not compatible:
            result.mismatch = True
            result.warning = (
                f"Extension '{extension or '(none)'}' suggests {result.extension_family}, "
                f"but the file signature indicates {result.detected_family} ({result.detected_format})."
            )
        elif result.extension_family == "image" and result.detected_family != "image":
            result.mismatch = True
            result.warning = "Image extension does not match the detected content."

    expected_by_format = next(
        (sig.extensions for sig in SIGNATURES if sig.format_name == result.detected_format), ()
    )
    result.expected_extensions = sorted({e for e in expected_by_format if e})

    if result.is_unknown and not result.error:
        result.warning = result.warning or "Format not recognised by the signature table; content remains unverified."
    return result


def identify_many(paths: list[str | Path]) -> list[Identification]:
    return [identify_file(path) for path in paths]
