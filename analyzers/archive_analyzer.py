"""Safe ZIP archive *listing* only — nothing is ever extracted here."""

from __future__ import annotations

import zipfile
from pathlib import Path, PurePosixPath

import config
from analyzers.base import AnalysisOutput


def _unsafe_path(name: str) -> str:
    if not name:
        return ""
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or (len(normalised) > 1 and normalised[1] == ":"):
        return "absolute path"
    path = PurePosixPath(normalised)
    if ".." in path.parts:
        return "parent-directory traversal"
    if any(part.startswith("~") for part in path.parts):
        return "home-directory expansion"
    return ""


def analyze_archive(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="archive_analyzer", category="archive")
    file_path = Path(path)
    try:
        archive = zipfile.ZipFile(file_path)
    except zipfile.BadZipFile:
        output.fail("Archive is malformed or not a ZIP file.")
        return output
    except (OSError, RuntimeError) as exc:
        output.fail(f"Archive could not be opened: {exc}")
        return output

    with archive:
        try:
            entries = archive.infolist()
        except Exception as exc:
            output.fail(f"ZIP central directory could not be read: {exc}")
            return output

        output.add("Archive name", file_path.name, source="filesystem")
        output.add("Entry count", len(entries), source="ZIP central directory", value_type="integer")
        output.add("Archive comment", "present" if archive.comment else "none", source="ZIP end record")

        if len(entries) > config.ZIP_MAX_ENTRIES:
            output.fail(
                f"Archive exceeds the safe entry limit ({config.ZIP_MAX_ENTRIES}); listing stopped. "
                "Increase the documented limit only if you understand the risk."
            )
            entries = entries[: config.ZIP_MAX_ENTRIES]

        total_uncompressed = sum(entry.file_size for entry in entries)
        total_compressed = sum(entry.compress_size for entry in entries)
        output.add("Total uncompressed size", total_uncompressed, source="ZIP metadata", value_type="integer")
        output.add("Total compressed size", total_compressed, source="ZIP metadata", value_type="integer")

        if total_uncompressed > config.ZIP_MAX_UNCOMPRESSED:
            output.warn(
                f"Declared uncompressed size exceeds the safe limit "
                f"({config.ZIP_MAX_UNCOMPRESSED // (1024 * 1024)} MiB). Potential ZIP bomb."
            )
        if total_uncompressed and total_compressed:
            ratio = total_uncompressed / max(total_compressed, 1)
            output.add("Compression ratio", f"{ratio:.1f}:1", source="calculated")
            if ratio > config.ZIP_MAX_RATIO:
                output.warn(
                    f"Compression ratio {ratio:.1f}:1 exceeds the safe threshold "
                    f"({config.ZIP_MAX_RATIO}:1). Do not extract this archive without further controls."
                )

        unsafe = []
        encrypted = 0
        duplicate_names: dict[str, int] = {}
        listed = []
        for entry in entries:
            unsafe_reason = _unsafe_path(entry.filename)
            if unsafe_reason:
                unsafe.append(f"{entry.filename} ({unsafe_reason})")
            if entry.flag_bits & 0x1:
                encrypted += 1
            duplicate_names[entry.filename] = duplicate_names.get(entry.filename, 0) + 1
            listed.append(
                {
                    "name": entry.filename,
                    "size": entry.file_size,
                    "compressed": entry.compress_size,
                    "method": _method_name(entry.compress_type),
                    "crc": f"{entry.CRC:08x}",
                    "is_dir": entry.is_dir(),
                    "encrypted": bool(entry.flag_bits & 0x1),
                    "modified": entry.date_time,
                    "unsafe": unsafe_reason,
                }
            )

        output.entries = listed
        if unsafe:
            output.fail(
                "Archive contains unsafe paths and must not be extracted naively: " + "; ".join(unsafe[:10])
            )
            output.warn("Path traversal entries can overwrite files outside the extraction directory.")
        if encrypted:
            output.warn(f"{encrypted} entr{'y' if encrypted == 1 else 'ies'} appear encrypted; contents were not accessed.")
        duplicates = {name: count for name, count in duplicate_names.items() if count > 1}
        if duplicates:
            output.warn(f"{len(duplicates)} duplicate entry name(s) found inside the archive.")

        output.add("File entries", sum(1 for entry in listed if not entry["is_dir"]), source="ZIP listing", value_type="integer")
        output.add("Directory entries", sum(1 for entry in listed if entry["is_dir"]), source="ZIP listing", value_type="integer")
        for entry in listed[:200]:
            output.add(
                f"Entry: {entry['name']}",
                f"{entry['size']} bytes, compressed {entry['compressed']}, method {entry['method']}, CRC {entry['crc']}"
                + (" [ENCRYPTED]" if entry["encrypted"] else "")
                + (f" [UNSAFE: {entry['unsafe']}]" if entry["unsafe"] else ""),
                source="ZIP central directory",
            )
        if len(listed) > 200:
            output.notes.append("Only the first 200 entries are shown in the metadata table; the full listing is available in the archive view.")

    output.notes.append("Archive contents were listed, not extracted. ForensiX does not open archive members automatically.")
    return output


def _method_name(method: int) -> str:
    return {
        0: "stored",
        8: "deflate",
        12: "bzip2",
        14: "lzma",
        99: "AES encrypted (unsupported for reading)",
    }.get(method, f"method {method}")
