"""SHA-256 manifest generation (plain-text + JSON)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import config


def build_manifest_text(data: dict[str, Any]) -> str:
    lines = [
        "# ForensiX SHA-256 evidence manifest",
        f"# Case: {data['case']['case_number']} — {data['case']['title']}",
        f"# Generated: {data['generated_at_utc']} UTC by {config.APP_NAME} v{config.VERSION}",
        "# Format: <sha256>  <evidence-number>/<filename>",
        "# A matching digest proves identical observed bytes, not provenance or authenticity.",
        "",
    ]
    for item in data["evidence"]:
        lines.append(f"{item['sha256']}  {item['evidence_number']}/{item['original_filename']}")
    return "\n".join(lines) + "\n"


def build_manifest_json(data: dict[str, Any]) -> str:
    return json.dumps(
        {
            "manifest_version": 1,
            "generated_at_utc": data["generated_at_utc"],
            "application": data["app"],
            "case_number": data["case"]["case_number"],
            "case_title": data["case"]["title"],
            "report_reference": data["report_reference"],
            "note": (
                "A matching digest proves that observed byte sequences are identical. It does not prove "
                "origin, ownership, authenticity or complete history."
            ),
            "evidence": [
                {
                    "evidence_number": item["evidence_number"],
                    "filename": item["original_filename"],
                    "size_bytes": item["size_bytes"],
                    "sha256": item["sha256"],
                    "sha512": item["sha512"] or None,
                    "verification_status": item["verification_status"],
                    "imported_at_utc": item["imported_at_utc"],
                }
                for item in data["evidence"]
            ],
        },
        indent=2,
        ensure_ascii=False,
    )


def write_manifest(data: dict[str, Any], directory: str | Path, stem: str) -> dict[str, Any]:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    text_path = directory / f"{stem}_manifest.sha256.txt"
    json_path = directory / f"{stem}_manifest.json"
    text_path.write_text(build_manifest_text(data), encoding="utf-8")
    json_path.write_text(build_manifest_json(data), encoding="utf-8")
    # HMAC-sign both manifests (local installation key). Failures to sign are
    # surfaced via signing_error rather than silently omitted.
    sig_text = sig_json = None
    signing_error = ""
    try:
        from core.signing import sign_file

        sig_text = sign_file(text_path)
        sig_json = sign_file(json_path)
    except Exception as exc:  # pragma: no cover - signing key IO edge case
        signing_error = str(exc)
    return {
        "text_path": text_path,
        "json_path": json_path,
        "text_sig_path": sig_text,
        "json_sig_path": sig_json,
        "signing_error": signing_error,
        "sha256": hashlib.sha256(text_path.read_bytes()).hexdigest(),
        "size_bytes": text_path.stat().st_size,
    }
