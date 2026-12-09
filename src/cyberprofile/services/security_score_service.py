"""Security score aggregation from stored findings/scans."""

from __future__ import annotations

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity

MODULE = "security_score"

CATEGORIES = {
    "Network Security": {"scanner"},
    "Web Security": {"web"},
    "Email Security": {"email"},
    "Domain Security": {"osint", "attack_surface"},
    "Threat Intelligence": {"threat_intel", "cve"},
    "Configuration Security": {"password", "file_analyzer", "log_analyzer", "phishing", "image_intel"},
}

# Aggregated/derived results must not feed back into the score.
EXCLUDED_MODULES = {MODULE, "ai"}

WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


def _score_for_findings(findings: list[dict]) -> dict:
    # 100 minus penalties, floor 0
    penalty = 0
    reasons = []
    for f in findings:
        sev = str(f.get("severity","info")).lower()
        penalty += WEIGHTS.get(sev, 0)
        if sev in ("critical","high","medium"):
            reasons.append(f"[{sev}] {f.get('title')}")
    score = max(0, 100 - penalty)
    return {"score": score, "penalty": penalty, "top_issues": reasons[:5]}


def compute_security_score(projects_service, project_id: int | None = None) -> ModuleResult:
    result = ModuleResult(module=MODULE, target=f"project:{project_id or 'all'}", profile="local")
    findings = [f for f in projects_service.list_findings(project_id=project_id, status="open", limit=5000)
                if f.get("module") not in EXCLUDED_MODULES]
    by_cat = {k: [] for k in CATEGORIES}
    for f in findings:
        mod = f.get("module")
        placed = False
        for cat, mods in CATEGORIES.items():
            if mod in mods:
                by_cat[cat].append(f); placed=True
        if not placed:
            by_cat["Configuration Security"].append(f)
    categories = {}
    for cat, items in by_cat.items():
        categories[cat] = _score_for_findings(items)
        categories[cat]["count"] = len(items)
    # overall weighted average by presence; categories with no data marked as no_data
    present = [v["score"] for v in categories.values() if v["count"] > 0]
    overall = round(sum(present)/len(present)) if present else 0
    data_state = "insufficient_data" if not present else "ok"
    # recommendations / priority
    priorities = []
    for cat, v in categories.items():
        for issue in v["top_issues"]:
            priorities.append({"category": cat, "issue": issue})
    result.data = {
        "overall": overall,
        "categories": categories,
        "data_state": data_state,
        "open_findings": len(findings),
        "priorities": priorities[:10],
        "note": "No data does not mean secure. Score is based only on available stored findings.",
    }
    sev = Severity.INFO if overall >= 80 else Severity.LOW if overall >= 60 else Severity.MEDIUM if overall >= 40 else Severity.HIGH
    result.findings.append(Finding(MODULE, result.target, f"Security score: {overall}/100", sev,
        "Aggregated from stored open findings. Categories without data are not proof of security.",
        f"open_findings={len(findings)}; categories_with_data={len(present)}", "Address highest severity issues first."))
    result.summary = f"Security score {overall}/100 based on {len(findings)} open findings ({len(present)} categories with data)."
    return result
