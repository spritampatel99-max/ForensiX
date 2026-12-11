"""Windows artefact inspection: LNK, Prefetch, EVTX and registry hives.

Read-only and defensive: every structure is bounds-checked, malformed files
produce recorded warnings instead of exceptions, and anything we cannot parse
(compressed Win10+ Prefetch payloads, encrypted hives) is stated honestly.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from analyzers.base import AnalysisOutput

EPOCH_DELTA = 11644473600  # seconds between 1601 and 1970 FILETIME epochs


def _filetime(value: int) -> datetime | None:
    if not value or value < 0:
        return None
    try:
        return datetime.fromtimestamp(value / 10_000_000 - EPOCH_DELTA, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _u16(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<H", data, off)[0] if 0 <= off <= len(data) - 2 else None


def _u32(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<I", data, off)[0] if 0 <= off <= len(data) - 4 else None


def _u64(data: bytes, off: int) -> int | None:
    return struct.unpack_from("<Q", data, off)[0] if 0 <= off <= len(data) - 8 else None


def _cstring(data: bytes, off: int, limit: int = 4096) -> str:
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        return ""
    try:
        return data[off:end].decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


def analyze_lnk(data: bytes, output: AnalysisOutput) -> None:
    if len(data) < 76 or data[0] != 0x4C or data[4:20] != LNK_CLSID:
        output.warn("File does not have a valid Windows Shell Link (.lnk) header.")
        return
    output.add("Artefact type", "Windows Shell Link (.lnk)", source="LNK header")
    flags = _u32(data, 20) or 0
    output.add("Link flags", hex(flags), source="LNK header")
    for label, off in (("Target creation time", 28), ("Target access time", 36), ("Target modification time", 44)):
        value = _u64(data, off)
        dt = _filetime(value or 0)
        if dt:
            output.add(label, dt.isoformat(), source="LNK header FILETIME")
            output.add_timestamp(label, dt.isoformat(), source="LNK file", method="FILETIME in Shell Link header", category="Windows artefact", confidence="Medium")
    target_size = _u32(data, 52)
    if target_size is not None:
        output.add("Target file size (header)", target_size, source="LNK header", value_type="integer")

    cursor = 76
    if flags & 0x0001:  # IDList
        size = _u16(data, cursor)
        if size is not None:
            cursor += 2 + size
    if flags & 0x0002 and cursor + 28 <= len(data):  # LinkInfo
        info_size = _u32(data, cursor) or 0
        local_off = _u32(data, cursor + 16)
        vol_label_off = _u32(data, cursor + 12)
        if local_off:
            target = _cstring(data, cursor + local_off)
            if target:
                output.add("Target path (LinkInfo)", target, source="LNK LinkInfo LocalBasePath")
        if vol_label_off:
            label = _cstring(data, cursor + vol_label_off)
            if label:
                output.add("Volume label (LinkInfo)", label, source="LNK LinkInfo")
        cursor += info_size if info_size else 28

    # StringData fields (UTF-16LE, length-prefixed) in fixed order.
    string_fields = [(0x0004, "Name"), (0x0008, "[IDList string]"), (0x0020, "Relative path"), (0x0040, "Working directory"), (0x0080, "Arguments"), (0x0100, "Icon location")]
    for flag, label in string_fields:
        if not (flags & flag) or cursor + 2 > len(data):
            continue
        count = _u16(data, cursor)
        cursor += 2
        if count is None:
            break
        raw = data[cursor:cursor + count * 2]
        cursor += count * 2
        try:
            text = raw.decode("utf-16-le", errors="replace").strip("\x00").strip()
        except Exception:
            text = ""
        if text:
            output.add(f"StringData: {label}", text, source="LNK StringData")
    output.notes.append("LNK contents are untrusted metadata; a target path proves only what the shortcut records.")


RUNCOUNT_OFFSET = {17: 96, 23: 144, 26: 208, 30: 208, 31: 208}
LASTRUN_OFFSET = {17: 120, 23: 128, 26: 128, 30: 128, 31: 128}


def analyze_prefetch(data: bytes, output: AnalysisOutput) -> None:
    output.add("Artefact type", "Windows Prefetch (.pf)", source="file signature")
    if data[:4] == b"MAM\x84":
        uncompressed = _u32(data, 4)
        output.add("Compressed payload size (declared)", uncompressed, source="MAM header", value_type="integer")
        output.warn(
            "Compressed (Windows 10/11) Prefetch: the LZXPRESS-Huffman payload was not decompressed by ForensiX. "
            "Use a dedicated Prefetch parser for these files; header facts only are reported here."
        )
        return
    version = _u32(data, 0)
    if version is None or data[4:8] != b"SCCA":
        output.warn("File does not have a recognisable Prefetch header (missing SCCA signature).")
        return
    version_names = {17: "Windows XP", 23: "Vista/7", 26: "Windows 8", 30: "Windows 10", 31: "Windows 11"}
    output.add("Prefetch version", f"{version} ({version_names.get(version, 'unknown')})", source="Prefetch header")
    file_size = _u32(data, 12)
    if file_size is not None:
        output.add("Prefetch file size (header)", file_size, source="Prefetch header", value_type="integer")
    try:
        exe = data[16:76].decode("utf-16-le", errors="replace").split("\x00")[0].strip()
    except Exception:
        exe = ""
    if exe:
        output.add("Executed file name", exe, source="Prefetch header")
    run_off = LASTRUN_OFFSET.get(version or 0, 128)
    dt = _filetime(_u64(data, run_off) or 0)
    if dt:
        output.add("Last run time", dt.isoformat(), source="Prefetch FILETIME fields")
        output.add_timestamp("Prefetch last run", dt.isoformat(), source="Prefetch file", method="FILETIME at documented version offset", category="Windows artefact", confidence="Medium")
    count_off = RUNCOUNT_OFFSET.get(version or 0)
    if count_off:
        run_count = _u32(data, count_off)
        if run_count is not None:
            output.add("Run count", run_count, source="Prefetch header", value_type="integer")
    output.notes.append("Prefetch timestamps/format vary by Windows version; offsets used are the documented version-specific ones.")


def analyze_evtx(path: Path, output: AnalysisOutput) -> None:
    output.add("Artefact type", "Windows Event Log (.evtx)", source="file signature")
    try:
        from Evtx.Evtx import Evtx  # python-evtx (optional dependency)
    except ImportError:
        output.warn(
            "python-evtx is not installed, so event records could not be decoded. "
            "Install requirements.txt to enable EVTX record extraction."
        )
        return
    events = 0
    try:

        with open(path, "rb") as handle:
            log = Evtx(handle)
            for record in log.records():
                if events >= 250:
                    break
                events += 1
                try:
                    xml_text = record.xml()
                except Exception:
                    continue
                event_id = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml_text)
                system_time = re.search(r'SystemTime="([^"]+)"', xml_text)
                channel = re.search(r"<Channel>([^<]+)</Channel>", xml_text)
                level = re.search(r"<Level>([^<]+)</Level>", xml_text)
                if event_id:
                    desc = f"EventID {event_id.group(1)}"
                    if channel:
                        desc += f" · {channel.group(1)}"
                    if level:
                        desc += f" · Level {level.group(1)}"
                    output.add(f"EVTX record {events}", desc, source="EVTX XML")
                if system_time:
                    output.add_timestamp(
                        f"EVTX EventID {event_id.group(1) if event_id else events}",
                        system_time.group(1),
                        source="EVTX log",
                        method="SystemTime from event XML (python-evtx)",
                        category="Windows artefact",
                        confidence="Medium",
                    )
    except Exception as exc:
        output.fail(f"EVTX records could not be decoded: {exc}")
        return
    output.add("EVTX records sampled", events, source="python-evtx", value_type="integer")
    if events >= 250:
        output.warn("Only the first 250 records were sampled.")
    output.notes.append("EVTX SystemTime values are UTC in the event XML; channel/level meaning is defined by the provider schema.")


def analyze_hive(data: bytes, output: AnalysisOutput) -> None:
    if data[:4] != b"regf":
        output.warn("File does not start with a registry hive ('regf') signature.")
        return
    output.add("Artefact type", "Windows registry hive", source="hive signature")
    seq1, seq2 = _u32(data, 4), _u32(data, 8)
    if seq1 is not None:
        output.add("Sequence numbers", f"{seq1} / {seq2}", source="hive header")
    root_off = _u32(data, 0x24)
    if root_off is not None:
        output.add("Root cell offset (header)", root_off, source="hive header", value_type="integer")

    # Heuristic nk-cell scan: locate 'nk' signatures with plausible name lengths.
    # This surfaces key names/timestamps without following cell chains; values
    # are enumerated separately by dedicated hive parsers.
    keys: list[tuple[int, str, datetime | None]] = []
    seen: set[tuple[int, str]] = set()
    pos = 0
    while len(keys) < 100:
        idx = data.find(b"nk", pos)
        if idx < 0 or idx + 0x4C > len(data):
            break
        pos = idx + 2
        flags = _u16(data, idx + 2)
        name_len = _u16(data, idx + 0x48)
        if name_len is None or not (0 < name_len <= 256) or idx + 0x4C + name_len > len(data):
            continue
        raw_name = data[idx + 0x4C: idx + 0x4C + name_len]
        if flags is not None and flags & 0x0020:  # compressed (ASCII) name
            name = raw_name.decode("latin-1", errors="replace")
        else:
            try:
                name = raw_name.decode("utf-16-le", errors="replace")
            except Exception:
                continue
        name = name.strip("\x00").strip()
        if not name or any(ord(c) < 32 for c in name):
            continue
        key = (idx, name)
        if key in seen:
            continue
        seen.add(key)
        dt = _filetime(_u64(data, idx + 4) or 0)
        keys.append((idx, name, dt))

    output.add("Key names found (nk scan)", len(keys), source="hive nk scan", value_type="integer")
    for offset, name, dt in keys[:50]:
        output.add(f"Key @0x{offset:X}", name + (f" · last-write {dt.isoformat()}" if dt else ""), source="hive nk scan")
        if dt:
            output.add_timestamp(f"Registry key {name}", dt.isoformat(), source="Registry hive", method="nk-cell last-write FILETIME (scan)", category="Windows artefact", confidence="Low")
    if keys:
        output.warn(
            "Key enumeration uses a bounded nk-cell scan (names/timestamps only). Values and full path reconstruction "
            "require a dedicated hive parser; treat scanned timestamps as Low confidence."
        )


def analyze_windows_artifacts(path: str | Path) -> AnalysisOutput:
    output = AnalysisOutput(analyzer="windows_artifact_analyzer", category="windows_artifact")
    file_path = Path(path)
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        output.fail(f"Artefact file could not be read: {exc}")
        return output
    if len(data) >= 20 and data[0] == 0x4C and data[4:20] == LNK_CLSID:
        analyze_lnk(data, output)
    elif data[:4] == b"MAM\x84" or (len(data) > 8 and data[4:8] == b"SCCA"):
        analyze_prefetch(data, output)
    elif data[:8] == b"ElfFile\x00" or file_path.suffix.lower() == ".evtx":
        analyze_evtx(file_path, output)
    elif data[:4] == b"regf":
        analyze_hive(data, output)
    else:
        output.warn(
            "No Windows artefact signature matched (expected LNK CLSID, Prefetch SCCA/MAM, EVTX 'ElfFile', or hive 'regf'). "
            "The file was not interpreted as a Windows artefact."
        )
        # Still surface printable strings hint for extensionless hives/logs.
        text = "".join(chr(b) if 32 <= b < 127 else " " for b in data[:20000])
        hits = [m.group(0) for m in re.finditer(r"[A-Za-z0-9_.\\-]{12,80}", text)][:10]
        if hits:
            output.add("Printable strings sample", "; ".join(hits[:5]), source="string scan (fallback)")
    return output
