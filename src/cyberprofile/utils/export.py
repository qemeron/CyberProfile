"""JSON and CSV export helpers."""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from cyberprofile.utils.errors import StorageError

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def export_json(path: str | Path, payload: Any) -> Path:
    target = Path(path)
    try:
        target.write_text(json.dumps(payload, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        raise StorageError(f"Could not write {target}: {exc}") from exc
    return target


def export_csv(path: str | Path, headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> Path:
    target = Path(path)
    try:
        with target.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(list(headers))
            for row in rows:
                writer.writerow([_csv_safe(cell) for cell in row])
    except OSError as exc:
        raise StorageError(f"Could not write {target}: {exc}") from exc
    return target


FINDING_HEADERS = ["Severity", "Module", "Target", "Title", "Description", "Evidence", "Remediation"]


def findings_to_rows(findings: Iterable[dict[str, Any]]) -> list[list[Any]]:
    return [
        [
            f.get("severity", ""),
            f.get("module", ""),
            f.get("target", ""),
            f.get("title", ""),
            f.get("description", ""),
            f.get("evidence", ""),
            f.get("remediation", ""),
        ]
        for f in findings
    ]
