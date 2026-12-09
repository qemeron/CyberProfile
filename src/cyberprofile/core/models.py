"""Result objects returned by every service."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cyberprofile.core.severity import Severity, parse_severity


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Finding:
    module: str
    target: str
    title: str
    severity: Severity = Severity.INFO
    description: str = ""
    evidence: str = ""
    remediation: str = ""

    def __post_init__(self) -> None:
        self.severity = parse_severity(self.severity)

    def to_dict(self) -> dict[str, Any]:
        return {"module": self.module, "target": self.target, "title": self.title, "severity": self.severity.value,
                "description": self.description, "evidence": self.evidence, "remediation": self.remediation}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        return cls(str(raw.get("module", "")), str(raw.get("target", "")), str(raw.get("title", "")),
                   parse_severity(raw.get("severity")), str(raw.get("description", "") or ""),
                   str(raw.get("evidence", "") or ""), str(raw.get("remediation", "") or ""))


@dataclass
class ModuleResult:
    module: str
    target: str
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    profile: str = ""
    duration: float = 0.0
    started_at: datetime = field(default_factory=_now)

    @property
    def status(self) -> str:
        """``ok`` without errors, ``partial`` when errors accompany results, ``error`` when nothing was produced."""
        if not self.errors:
            return "ok"
        return "partial" if (self.findings or self.data) else "error"

    def to_dict(self) -> dict[str, Any]:
        return {"module": self.module, "target": self.target, "summary": self.summary, "profile": self.profile,
                "status": self.status, "duration": round(float(self.duration or 0.0), 3),
                "started_at": self.started_at.isoformat(), "data": self.data,
                "findings": [f.to_dict() for f in self.findings], "errors": list(self.errors)}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ModuleResult:
        started = _now()
        text = raw.get("started_at")
        if isinstance(text, str):
            try:
                started = datetime.fromisoformat(text)
                if started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        try:
            duration = float(raw.get("duration") or 0.0)
        except (TypeError, ValueError):
            duration = 0.0
        return cls(module=str(raw.get("module", "")), target=str(raw.get("target", "")),
                   summary=str(raw.get("summary", "") or ""),
                   data=raw.get("data") if isinstance(raw.get("data"), dict) else {},
                   findings=[Finding.from_dict(f) for f in raw.get("findings") or [] if isinstance(f, dict)],
                   errors=[str(e) for e in raw.get("errors") or []], profile=str(raw.get("profile", "") or ""),
                   duration=duration, started_at=started)
