"""Duplicate content detection based on SHA-256 equality."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from typing import Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from database.models import Case, Evidence
from core.timeutil import human_size, iso_utc


@dataclass
class DuplicateGroup:
    sha256: str
    size_bytes: int
    items: list[Evidence] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.items)

    @property
    def wasted_bytes(self) -> int:
        return self.size_bytes * max(0, self.count - 1)


def find_duplicates(
    session: Session,
    *,
    case_id: str | None = None,
    include_demo: bool = True,
    min_group_size: int = 2,
) -> list[DuplicateGroup]:
    query = (
        select(Evidence.sha256, func.count(Evidence.id))
        .where(Evidence.sha256 != "")
        .group_by(Evidence.sha256)
        .having(func.count(Evidence.id) >= min_group_size)
    )
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    if not include_demo:
        query = query.where(Evidence.is_demo.is_(False))

    groups: list[DuplicateGroup] = []
    for digest, _count in session.execute(query.order_by(func.count(Evidence.id).desc())).all():
        item_query = select(Evidence).where(Evidence.sha256 == digest)
        if case_id:
            item_query = item_query.where(Evidence.case_id == case_id)
        if not include_demo:
            item_query = item_query.where(Evidence.is_demo.is_(False))
        items = list(session.scalars(item_query.order_by(Evidence.imported_at)))
        if len(items) >= min_group_size:
            groups.append(DuplicateGroup(sha256=digest, size_bytes=items[0].size_bytes, items=items))
    return groups


def group_summary(group: DuplicateGroup) -> dict[str, object]:
    return {
        "sha256": group.sha256,
        "size_bytes": group.size_bytes,
        "size": human_size(group.size_bytes),
        "count": group.count,
        "wasted_bytes": group.wasted_bytes,
        "items": [
            {
                "evidence_id": item.id,
                "evidence_number": item.evidence_number,
                "filename": item.original_filename,
                "case_id": item.case_id,
                "source_path": item.source_path,
                "stored_path": item.stored_path,
                "imported_at": iso_utc(item.imported_at),
            }
            for item in group.items
        ],
    }


def export_duplicates_csv(groups: Iterable[DuplicateGroup], case_numbers: dict[str, str] | None = None) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["sha256", "size_bytes", "group_count", "evidence_number", "filename", "case", "source_path", "stored_path"])
    for group in groups:
        for item in group.items:
            writer.writerow(
                [
                    group.sha256,
                    group.size_bytes,
                    group.count,
                    item.evidence_number,
                    _csv_safe(item.original_filename),
                    _csv_safe((case_numbers or {}).get(item.case_id, item.case_id)),
                    _csv_safe(item.source_path),
                    _csv_safe(item.stored_path),
                ]
            )
    return buffer.getvalue()


def export_duplicates_json(groups: Iterable[DuplicateGroup]) -> str:
    return json.dumps(
        {
            "note": "Identical SHA-256 values indicate identical byte sequences. They do not prove identical provenance.",
            "groups": [group_summary(group) for group in groups],
        },
        indent=2,
        ensure_ascii=False,
    )


def _csv_safe(value: str) -> str:
    text = str(value or "")
    return "'" + text if text[:1] in {"=", "+", "-", "@"} else text
