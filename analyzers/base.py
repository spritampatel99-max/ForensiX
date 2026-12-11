"""Shared analyzer contract.

Every analyzer is read-only, returns plain data and never raises for malformed
input: problems are placed in ``errors`` / ``warnings`` so the caller can record
them against the evidence instead of crashing the application.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Field:
    key: str
    value: str
    source: str = ""
    note: str = ""
    value_type: str = "string"


@dataclass
class TimestampCandidate:
    description: str
    original_value: str
    source: str
    extraction_method: str
    category: str = "Metadata"
    confidence: str = "Medium"
    quality: str = "naive"


@dataclass
class AnalysisOutput:
    analyzer: str
    category: str = "general"
    fields: list[Field] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    timestamps: list[TimestampCandidate] = field(default_factory=list)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    tables: list[dict[str, Any]] = field(default_factory=list)
    entries: list[dict[str, Any]] = field(default_factory=list)

    def add(self, key: str, value: Any, *, source: str = "", note: str = "", value_type: str = "string") -> None:
        if value is None:
            return
        text = str(value)
        if not text or text.lower() in {"none", "null"}:
            return
        self.fields.append(Field(key=key, value=text, source=source, note=note, value_type=value_type))

    def add_timestamp(
        self,
        description: str,
        value: Any,
        *,
        source: str,
        method: str,
        category: str = "Metadata",
        confidence: str = "Medium",
    ) -> None:
        if value is None:
            return
        text = str(value).strip()
        if not text or text.lower() in {"none", "null", "0"}:
            return
        self.timestamps.append(
            TimestampCandidate(
                description=description,
                original_value=text,
                source=source,
                extraction_method=method,
                category=category,
                confidence=confidence,
            )
        )

    def warn(self, message: str) -> None:
        if message and message not in self.warnings:
            self.warnings.append(message)

    def fail(self, message: str) -> None:
        if message and message not in self.errors:
            self.errors.append(message)
