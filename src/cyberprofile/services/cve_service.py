"""NVD CVE intelligence.

IMPORTANT: results from this module are *candidates*. A keyword or CPE match shows that
an advisory mentions a product; it does not prove that a given system is vulnerable.
Confirmation requires authorized, manual verification (version, configuration, patches).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from cyberprofile.config import Settings
from cyberprofile.core.models import ModuleResult
from cyberprofile.core.severity import Severity, severity_from_cvss
from cyberprofile.services.common import ProgressCallback, Stopwatch, build_session, notify
from cyberprofile.utils.errors import NetworkError, ValidationError
from cyberprofile.utils.validators import validate_cve_id, validate_keyword

MODULE = "cve"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

MATCH_LABELS = {
    "id_lookup": "Identifier lookup",
    "cpe_version": "CPE version match - likely applicable, verify before reporting",
    "cpe_product": "Product matches, version not matched or unknown - needs verification",
    "keyword": "Keyword match only - NOT a confirmed vulnerability",
}

_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


@dataclass
class CveRecord:
    cve_id: str
    published: str = ""
    modified: str = ""
    status: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_version: str = ""
    severity: Severity = Severity.INFO
    vector: str = ""
    weaknesses: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    cpe_matches: list[dict[str, Any]] = field(default_factory=list)
    match_type: str = "keyword"

    @property
    def match_label(self) -> str:
        return MATCH_LABELS.get(self.match_type, self.match_type)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id, "published": self.published, "modified": self.modified, "status": self.status,
            "description": self.description, "cvss_score": self.cvss_score, "cvss_version": self.cvss_version,
            "severity": self.severity.value, "vector": self.vector, "weaknesses": self.weaknesses,
            "references": self.references, "match_type": self.match_type, "match_label": self.match_label,
        }


def parse_cve_item(item: dict[str, Any]) -> CveRecord:
    """Convert one NVD API 2.0 vulnerability object into a :class:`CveRecord`."""
    cve = item.get("cve", item)
    description = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, version, vector, severity_text = None, "", "", ""
    metrics = cve.get("metrics", {})
    for key in _METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        score = data.get("baseScore")
        version = str(data.get("version", ""))
        vector = data.get("vectorString", "")
        severity_text = data.get("baseSeverity") or entry.get("baseSeverity") or ""
        break
    severity = Severity(severity_text.lower()) if severity_text.lower() in {s.value for s in Severity} else severity_from_cvss(score)
    weaknesses = sorted({d.get("value", "") for w in cve.get("weaknesses", []) for d in w.get("description", [])
                         if str(d.get("value", "")).startswith("CWE-")})
    matches = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                matches.append(m)
    refs = [r.get("url", "") for r in cve.get("references", []) if r.get("url")]
    return CveRecord(
        cve_id=cve.get("id", ""), published=cve.get("published", ""), modified=cve.get("lastModified", ""),
        status=cve.get("vulnStatus", ""), description=description, cvss_score=score, cvss_version=version,
        severity=severity, vector=vector, weaknesses=weaknesses, references=refs, cpe_matches=matches)


# ----------------------------------------------------------------- matching


def version_key(value: str) -> tuple:
    """Approximate, dependency-free version ordering key."""
    parts = re.findall(r"\d+|[a-zA-Z]+", value.lower())
    return tuple((0, int(p)) if p.isdigit() else (-1, p) for p in parts)


def _in_range(version: str, match: dict[str, Any]) -> bool:
    key = version_key(version)
    if (v := match.get("versionStartIncluding")) and key < version_key(v):
        return False
    if (v := match.get("versionStartExcluding")) and key <= version_key(v):
        return False
    if (v := match.get("versionEndIncluding")) and key > version_key(v):
        return False
    if (v := match.get("versionEndExcluding")) and key >= version_key(v):
        return False
    return True


def _norm(text: str) -> str:
    return re.sub(r"[\s\-]+", "_", text.strip().lower())


def assess_match(record: CveRecord, product: str, version: str | None = None) -> str:
    """Classify how well a record's CPE data matches ``product``/``version``.

    Returns ``cpe_version``, ``cpe_product`` or ``keyword``. Even ``cpe_version`` is only
    a strong indication; it is never proof of exploitability.
    """
    wanted = _norm(product)
    product_seen = False
    for match in record.cpe_matches:
        if not match.get("vulnerable"):
            continue
        parts = str(match.get("criteria", "")).split(":")
        if len(parts) < 6:
            continue
        vendor, prod, cpe_version = _norm(parts[3]), _norm(parts[4]), parts[5]
        if wanted not in (prod, f"{vendor}_{prod}", vendor) and wanted not in prod:
            continue
        product_seen = True
        if not version:
            continue
        if cpe_version not in ("*", "-"):
            if version_key(cpe_version) == version_key(version):
                return "cpe_version"
            continue
        if _in_range(version, match):
            return "cpe_version"
    return "cpe_product" if product_seen else "keyword"


# ------------------------------------------------------------------- client


class NvdClient:
    def __init__(self, api_key: str = "", session: Any = None, timeout: int = 30) -> None:
        self.api_key = api_key
        self.session = session
        self.timeout = timeout

    def _request(self, params: dict[str, Any]) -> list[CveRecord]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            response = self.session.get(NVD_URL, params=params, headers=headers, timeout=self.timeout)
        except Exception as exc:  # noqa: BLE001
            raise NetworkError(f"NVD request failed: {type(exc).__name__}") from exc
        if response.status_code in (403, 429):
            raise NetworkError("NVD rate limit reached. Wait about 30 seconds or add a free NVD API key in Settings.")
        if response.status_code != 200:
            raise NetworkError(f"NVD returned HTTP {response.status_code}.")
        try:
            payload = response.json()
        except ValueError as exc:
            raise NetworkError("NVD returned invalid JSON.") from exc
        return [parse_cve_item(v) for v in payload.get("vulnerabilities", [])]

    def get_cve(self, cve_id: str) -> CveRecord | None:
        records = self._request({"cveId": validate_cve_id(cve_id)})
        if records:
            records[0].match_type = "id_lookup"
        return records[0] if records else None

    def search_keyword(self, keyword: str, limit: int = 50) -> list[CveRecord]:
        records = self._request({"keywordSearch": validate_keyword(keyword), "resultsPerPage": max(1, min(limit, 200))})
        return records

    def search_cpe(self, vendor: str, product: str, version: str, limit: int = 100) -> list[CveRecord]:
        for label, value in (("Vendor", vendor), ("Product", product), ("Version", version)):
            if not re.fullmatch(r"[A-Za-z0-9._\-+]{1,80}", value.strip()):
                raise ValidationError(f"{label} may only contain letters, digits and . _ - +")
        virtual = f"cpe:2.3:a:{_norm(vendor)}:{_norm(product)}:{version.strip()}"
        return self._request({"virtualMatchString": virtual, "resultsPerPage": max(1, min(limit, 200))})


def run_cve_search(
    query: str,
    settings: Settings,
    *,
    vendor: str = "",
    product: str = "",
    version: str = "",
    session: Any = None,
    progress: ProgressCallback | None = None,
) -> ModuleResult:
    """Look up a CVE ID, search by keyword, or use product/version matching assistance."""
    query = (query or "").strip()
    client = NvdClient(settings.effective_nvd_key(), session or build_session(settings))
    watch = Stopwatch()
    records: list[CveRecord] = []
    mode = ""

    if query and re.fullmatch(r"(?i)cve-\d{4}-\d{4,19}", query):
        mode = "CVE identifier lookup"
        notify(progress, "Fetching CVE record...")
        record = client.get_cve(query)
        records = [record] if record else []
    elif vendor.strip() and product.strip() and version.strip():
        mode = "Product / version (CPE) search"
        notify(progress, "Searching NVD by CPE...")
        records = client.search_cpe(vendor, product, version)
        for r in records:
            r.match_type = assess_match(r, product, version)
    else:
        keyword = query or " ".join(x for x in (product.strip(), version.strip()) if x)
        if not keyword:
            raise ValidationError("Enter a CVE ID, a keyword, or vendor + product + version.")
        mode = "Keyword search"
        notify(progress, "Searching NVD by keyword...")
        records = client.search_keyword(keyword)
        for r in records:
            r.match_type = assess_match(r, product, version) if product.strip() else "keyword"

    order = {"id_lookup": 0, "cpe_version": 1, "cpe_product": 2, "keyword": 3}
    records.sort(key=lambda r: (order.get(r.match_type, 9), -(r.cvss_score or 0)))
    result = ModuleResult(module=MODULE, target=query or f"{product} {version}".strip(), profile=mode)
    result.data = {
        "mode": mode,
        "records": [r.to_dict() for r in records],
        "disclaimer": "Results are candidate matches from NVD data, not confirmed vulnerabilities.",
    }
    result.summary = f"{len(records)} CVE record(s) from {mode.lower()}. Candidates only - verify before reporting."
    result.duration = watch.elapsed
    return result
