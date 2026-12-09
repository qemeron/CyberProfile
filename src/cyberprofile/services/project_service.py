"""Projects, clients, scope, notes, history, findings and statistics."""

from __future__ import annotations

import json
from collections import Counter
from datetime import date
from typing import Any

from sqlalchemy import func, or_, select

from cyberprofile.core.authorization import ScopeEntry
from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import SEVERITY_ORDER, count_by_severity, parse_severity
from cyberprofile.db.models import (AuditSnapshot, Client, EvidenceItem, FindingRecord, Note, Project, ReportRecord,
                                    ScanRecord, ScopeTarget)
from cyberprofile.db.session import Database
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.validators import validate_scope_entry, validate_text

PROJECT_STATUSES = ("planned", "active", "on_hold", "completed", "archived")
FINDING_STATUSES = ("open", "accepted", "remediated", "false_positive")


def _iso(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M") if value else ""


def _client_dict(c: Client) -> dict[str, Any]:
    return {"id": c.id, "name": c.name, "contact": c.contact, "created_at": _iso(c.created_at)}


def _finding_dict(f: FindingRecord) -> dict[str, Any]:
    return {"id": f.id, "project_id": f.project_id, "scan_id": f.scan_id, "module": f.module, "target": f.target,
            "title": f.title, "severity": f.severity, "description": f.description, "evidence": f.evidence,
            "remediation": f.remediation, "status": f.status, "created_at": _iso(f.created_at)}


def _scan_dict(s: ScanRecord, with_result: bool = False) -> dict[str, Any]:
    out = {"id": s.id, "project_id": s.project_id, "module": s.module, "target": s.target, "profile": s.profile,
           "status": s.status, "summary": s.summary, "duration": s.duration, "started_at": _iso(s.started_at)}
    if with_result:
        try:
            out["result"] = json.loads(s.result_json)
        except ValueError:
            out["result"] = {}
    return out


class ProjectService:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------- clients
    def create_client(self, name: str, contact: str = "") -> dict[str, Any]:
        name = validate_text(name, "Client name", max_len=200)
        contact = validate_text(contact, "Contact", max_len=200, allow_empty=True)
        with self.db.session_scope() as s:
            if s.scalar(select(Client).where(func.lower(Client.name) == name.lower())):
                raise ValidationError(f"A client named '{name}' already exists.")
            client = Client(name=name, contact=contact)
            s.add(client)
            s.flush()
            return _client_dict(client)

    def list_clients(self) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            return [_client_dict(c) for c in s.scalars(select(Client).order_by(Client.name))]

    def delete_client(self, client_id: int) -> None:
        with self.db.session_scope() as s:
            client = s.get(Client, client_id)
            if client:
                s.delete(client)

    # ------------------------------------------------------------ projects
    def create_project(self, name: str, client_id: int | None = None, description: str = "", assessor: str = "",
                       assessment_date: str | None = None, status: str = "planned") -> dict[str, Any]:
        name = validate_text(name, "Project name", max_len=200)
        description = validate_text(description, "Description", max_len=5000, allow_empty=True)
        assessor = validate_text(assessor, "Assessor", max_len=200, allow_empty=True)
        if status not in PROJECT_STATUSES:
            raise ValidationError("Invalid project status.")
        when = assessment_date or date.today().isoformat()
        try:
            date.fromisoformat(when)
        except ValueError as exc:
            raise ValidationError("Assessment date must be YYYY-MM-DD.") from exc
        with self.db.session_scope() as s:
            if client_id is not None and not s.get(Client, client_id):
                raise ValidationError("Selected client does not exist.")
            project = Project(name=name, client_id=client_id, description=description, assessor=assessor,
                              assessment_date=when, status=status)
            s.add(project)
            s.flush()
            return self._project_dict(s, project)

    def _project_dict(self, s, p: Project) -> dict[str, Any]:
        return {"id": p.id, "name": p.name, "client_id": p.client_id, "client": p.client.name if p.client else "",
                "status": p.status, "description": p.description, "assessor": p.assessor,
                "assessment_date": p.assessment_date, "created_at": _iso(p.created_at),
                "scope_count": len(p.scope_targets), "finding_count": len(p.findings), "scan_count": len(p.scans)}

    def list_projects(self, search: str = "", status: str = "") -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(Project).order_by(Project.created_at.desc())
            if status:
                stmt = stmt.where(Project.status == status)
            if search.strip():
                like = f"%{search.strip()}%"
                stmt = stmt.where(or_(Project.name.ilike(like), Project.description.ilike(like)))
            return [self._project_dict(s, p) for p in s.scalars(stmt)]

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        with self.db.session_scope() as s:
            p = s.get(Project, project_id)
            return self._project_dict(s, p) if p else None

    def update_project_status(self, project_id: int, status: str) -> None:
        if status not in PROJECT_STATUSES:
            raise ValidationError("Invalid project status.")
        with self.db.session_scope() as s:
            p = s.get(Project, project_id)
            if p:
                p.status = status

    def delete_project(self, project_id: int) -> None:
        with self.db.session_scope() as s:
            p = s.get(Project, project_id)
            if p:
                s.delete(p)

    # --------------------------------------------------------------- scope
    def add_scope_target(self, project_id: int, value: str, comment: str = "") -> dict[str, Any]:
        kind, normalised = validate_scope_entry(value)
        comment = validate_text(comment, "Comment", max_len=255, allow_empty=True)
        with self.db.session_scope() as s:
            if not s.get(Project, project_id):
                raise ValidationError("Project does not exist.")
            if s.scalar(select(ScopeTarget).where(ScopeTarget.project_id == project_id, ScopeTarget.value == normalised)):
                raise ValidationError(f"{normalised} is already in the scope.")
            target = ScopeTarget(project_id=project_id, kind=kind, value=normalised, comment=comment)
            s.add(target)
            s.flush()
            return {"id": target.id, "kind": kind, "value": normalised, "comment": comment}

    def list_scope(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            rows = s.scalars(select(ScopeTarget).where(ScopeTarget.project_id == project_id).order_by(ScopeTarget.kind, ScopeTarget.value))
            return [{"id": t.id, "kind": t.kind, "value": t.value, "comment": t.comment} for t in rows]

    def scope_entries(self, project_id: int | None) -> list[ScopeEntry]:
        if project_id is None:
            return []
        return [(t["kind"], t["value"]) for t in self.list_scope(project_id)]

    def remove_scope_target(self, target_id: int) -> None:
        with self.db.session_scope() as s:
            t = s.get(ScopeTarget, target_id)
            if t:
                s.delete(t)

    # --------------------------------------------------------------- notes
    def add_note(self, project_id: int, title: str, body: str) -> dict[str, Any]:
        title = validate_text(title, "Note title", max_len=200)
        body = validate_text(body, "Note", max_len=20000, allow_empty=True)
        with self.db.session_scope() as s:
            if not s.get(Project, project_id):
                raise ValidationError("Project does not exist.")
            note = Note(project_id=project_id, title=title, body=body)
            s.add(note)
            s.flush()
            return {"id": note.id, "title": title, "body": body, "created_at": _iso(note.created_at)}

    def list_notes(self, project_id: int) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            rows = s.scalars(select(Note).where(Note.project_id == project_id).order_by(Note.created_at.desc()))
            return [{"id": n.id, "title": n.title, "body": n.body, "created_at": _iso(n.created_at)} for n in rows]

    def delete_note(self, note_id: int) -> None:
        with self.db.session_scope() as s:
            n = s.get(Note, note_id)
            if n:
                s.delete(n)

    # ----------------------------------------------------- results & history
    def save_result(self, result: ModuleResult, project_id: int | None = None, save_findings: bool = True) -> int:
        """Persist a module result (history) and optionally its findings. Returns the scan id."""
        payload = json.dumps(result.to_dict(), default=str)
        with self.db.session_scope() as s:
            if project_id is not None and not s.get(Project, project_id):
                project_id = None
            record = ScanRecord(project_id=project_id, module=result.module, target=result.target[:500],
                                profile=result.profile, status=result.status, summary=result.summary,
                                duration=result.duration, result_json=payload,
                                started_at=result.started_at.replace(tzinfo=None))
            s.add(record)
            s.flush()
            scan_id = record.id
            if save_findings:
                for f in result.findings:
                    s.add(self._finding_row(f, project_id, scan_id))
        return scan_id

    @staticmethod
    def _finding_row(f: Finding, project_id: int | None, scan_id: int | None) -> FindingRecord:
        return FindingRecord(project_id=project_id, scan_id=scan_id, module=f.module, target=f.target[:500],
                             title=f.title[:500], severity=f.severity.value, description=f.description,
                             evidence=f.evidence, remediation=f.remediation)

    def add_findings(self, findings: list[Finding], project_id: int | None, scan_id: int | None = None) -> int:
        with self.db.session_scope() as s:
            for f in findings:
                s.add(self._finding_row(f, project_id, scan_id))
        return len(findings)

    def list_scans(self, project_id: int | None = None, module: str = "", search: str = "", limit: int = 500) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(ScanRecord).order_by(ScanRecord.started_at.desc()).limit(limit)
            if project_id is not None:
                stmt = stmt.where(ScanRecord.project_id == project_id)
            if module:
                stmt = stmt.where(ScanRecord.module == module)
            if search.strip():
                like = f"%{search.strip()}%"
                stmt = stmt.where(or_(ScanRecord.target.ilike(like), ScanRecord.summary.ilike(like)))
            return [_scan_dict(r) for r in s.scalars(stmt)]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self.db.session_scope() as s:
            r = s.get(ScanRecord, scan_id)
            return _scan_dict(r, with_result=True) if r else None

    def delete_scan(self, scan_id: int) -> None:
        with self.db.session_scope() as s:
            r = s.get(ScanRecord, scan_id)
            if r:
                s.delete(r)

    # ------------------------------------------------------------ findings
    def list_findings(self, project_id: int | None = None, severity: str = "", search: str = "",
                      status: str = "", limit: int = 2000) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(FindingRecord).limit(limit)
            if project_id is not None:
                stmt = stmt.where(FindingRecord.project_id == project_id)
            if severity:
                stmt = stmt.where(FindingRecord.severity == severity)
            if status:
                stmt = stmt.where(FindingRecord.status == status)
            if search.strip():
                like = f"%{search.strip()}%"
                stmt = stmt.where(or_(FindingRecord.title.ilike(like), FindingRecord.target.ilike(like),
                                      FindingRecord.description.ilike(like)))
            rows = [_finding_dict(f) for f in s.scalars(stmt)]
        rows.sort(key=lambda r: (-parse_severity(r["severity"]).rank, r["title"]))
        return rows

    def update_finding_status(self, finding_id: int, status: str) -> None:
        if status not in FINDING_STATUSES:
            raise ValidationError("Invalid finding status.")
        with self.db.session_scope() as s:
            f = s.get(FindingRecord, finding_id)
            if f:
                f.status = status

    def delete_finding(self, finding_id: int) -> None:
        with self.db.session_scope() as s:
            f = s.get(FindingRecord, finding_id)
            if f:
                s.delete(f)

    # ----------------------------------------------------------- inventory
    def inventory(self, project_id: int | None = None) -> list[dict[str, Any]]:
        """Merge stored scanner results into a host inventory (latest data wins)."""
        hosts: dict[str, dict[str, Any]] = {}
        for scan in reversed(self.list_scans(project_id=project_id, module="scanner", limit=1000)):
            full = self.get_scan(scan["id"])
            for host in (full or {}).get("result", {}).get("data", {}).get("hosts", []):
                if host.get("status") != "up":
                    continue
                entry = hosts.setdefault(host["address"], {"address": host["address"], "hostnames": [], "ports": {}, "last_seen": ""})
                entry["last_seen"] = scan["started_at"]
                entry["hostnames"] = sorted(set(entry["hostnames"]) | set(host.get("hostnames", [])))
                for port in host.get("ports", []):
                    if port.get("state") == "open":
                        entry["ports"][f"{port['port']}/{port['protocol']}"] = port
        result = []
        for entry in hosts.values():
            entry["ports"] = [entry["ports"][k] for k in sorted(entry["ports"], key=lambda k: int(k.split("/")[0]))]
            result.append(entry)
        return sorted(result, key=lambda e: e["address"])

    # --------------------------------------------------------------- stats
    def stats(self) -> dict[str, Any]:
        with self.db.session_scope() as s:
            severities = [row[0] for row in s.execute(select(FindingRecord.severity).where(FindingRecord.status == "open"))]
            counts = count_by_severity(severities)
            modules = Counter(row[0] for row in s.execute(select(ScanRecord.module)))
            return {
                "projects": s.scalar(select(func.count(Project.id))) or 0,
                "active_projects": s.scalar(select(func.count(Project.id)).where(Project.status == "active")) or 0,
                "clients": s.scalar(select(func.count(Client.id))) or 0,
                "scans": s.scalar(select(func.count(ScanRecord.id))) or 0,
                "findings": len(severities),
                "severity_counts": counts,
                "critical_high": counts["critical"] + counts["high"],
                "scans_by_module": dict(modules),
            }

    # ------------------------------------------------------------- reports
    def add_report_record(self, project_id: int | None, title: str, path: str) -> None:
        with self.db.session_scope() as s:
            s.add(ReportRecord(project_id=project_id, title=title[:300], path=path[:1000]))

    def list_reports(self, project_id: int | None = None) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(ReportRecord).order_by(ReportRecord.created_at.desc())
            if project_id is not None:
                stmt = stmt.where(ReportRecord.project_id == project_id)
            return [{"id": r.id, "project_id": r.project_id, "title": r.title, "path": r.path,
                     "created_at": _iso(r.created_at)} for r in s.scalars(stmt)]

    # ------------------------------------------------------------ evidence
    def add_evidence(self, *, project_id: int | None, kind: str, title: str, description: str = "",
                     source: str = "", sha256: str = "", metadata: dict[str, Any] | None = None) -> int:
        with self.db.session_scope() as s:
            if project_id is not None and not s.get(Project, project_id):
                project_id = None
            row = EvidenceItem(project_id=project_id, kind=(kind or 'note')[:40], title=title[:300],
                               description=description or '', source=(source or '')[:1000], sha256=(sha256 or '')[:64],
                               metadata_json=json.dumps(metadata or {}, ensure_ascii=False))
            s.add(row)
            s.flush()
            return row.id

    def list_evidence(self, project_id: int | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(EvidenceItem).order_by(EvidenceItem.collected_at.desc()).limit(limit)
            if project_id is not None:
                stmt = stmt.where(EvidenceItem.project_id == project_id)
            out = []
            for r in s.scalars(stmt):
                try: meta = json.loads(r.metadata_json)
                except Exception: meta = {}
                out.append({"id": r.id, "project_id": r.project_id, "kind": r.kind, "title": r.title,
                            "description": r.description, "source": r.source, "sha256": r.sha256,
                            "metadata": meta, "collected_at": _iso(r.collected_at)})
            return out

    def delete_evidence(self, evidence_id: int) -> None:
        with self.db.session_scope() as s:
            row = s.get(EvidenceItem, evidence_id)
            if row:
                s.delete(row)

    # ------------------------------------------------------------- audits
    def add_audit_snapshot(self, *, project_id: int | None, name: str, summary: str, score: int, snapshot: dict[str, Any]) -> int:
        with self.db.session_scope() as s:
            if project_id is not None and not s.get(Project, project_id):
                project_id = None
            row = AuditSnapshot(project_id=project_id, name=name[:300], summary=summary[:5000], score=int(score),
                                snapshot_json=json.dumps(snapshot, ensure_ascii=False))
            s.add(row)
            s.flush()
            return row.id

    def list_audit_snapshots(self, project_id: int | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self.db.session_scope() as s:
            stmt = select(AuditSnapshot).order_by(AuditSnapshot.created_at.desc()).limit(limit)
            if project_id is not None:
                stmt = stmt.where(AuditSnapshot.project_id == project_id)
            out = []
            for r in s.scalars(stmt):
                try: snap = json.loads(r.snapshot_json)
                except Exception: snap = {}
                out.append({"id": r.id, "project_id": r.project_id, "name": r.name, "summary": r.summary,
                            "score": r.score, "snapshot": snap, "created_at": _iso(r.created_at)})
            return out

    def severity_order(self) -> list[str]:
        return [x.value for x in SEVERITY_ORDER]
