"""Severity levels shared by every module."""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)

    @property
    def label(self) -> str:
        return self.value.capitalize()

    def __str__(self) -> str:
        return self.value


# Ascending order: INFO ... CRITICAL.
SEVERITY_ORDER: list[Severity] = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.INFO: "#60A5FA",
    Severity.LOW: "#34D399",
    Severity.MEDIUM: "#FBBF24",
    Severity.HIGH: "#F97316",
    Severity.CRITICAL: "#EF4444",
}


def parse_severity(value: Any) -> Severity:
    """Lenient conversion; unknown values become INFO."""
    if isinstance(value, Severity):
        return value
    text = str(value or "").strip().lower()
    for sev in Severity:
        if sev.value == text:
            return sev
    return Severity.INFO


def severity_from_cvss(score: float | None) -> Severity:
    """Map a CVSS base score to the qualitative CVSS v3 rating."""
    if score is None:
        return Severity.INFO
    try:
        score = float(score)
    except (TypeError, ValueError):
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def count_by_severity(values: Iterable[Any]) -> dict[str, int]:
    """Count severities; every level is present in the result (keyed by value)."""
    counts = {sev.value: 0 for sev in SEVERITY_ORDER}
    for value in values:
        counts[parse_severity(value).value] += 1
    return counts
