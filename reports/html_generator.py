"""Jinja2 HTML report rendering."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

import config
from reports.report_builder import manifest_lines

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "htm", "xml", "j2"]),
        trim_blocks=False,
        lstrip_blocks=False,
    )


def render_html(data: dict[str, Any]) -> str:
    environment = _environment()
    template = environment.get_template("report.html.j2")
    return template.render(data=data, manifest=manifest_lines(data["evidence"]))


def write_html_report(data: dict[str, Any], output_path: str | Path) -> dict[str, Any]:
    html = render_html(data)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"path": path, "sha256": digest, "size_bytes": path.stat().st_size, "format": "html"}


def html_preview(data: dict[str, Any]) -> str:
    """Return the report HTML for an in-app preview (rendered inside an iframe)."""
    return render_html(data)
