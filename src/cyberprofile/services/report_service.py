"""Assemble report data from stored project information."""

from __future__ import annotations

from pathlib import Path

from cyberprofile.reports.pdf_report import ReportData, generate_pdf_report
from cyberprofile.services.project_service import ProjectService
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.validators import validate_text


def build_report_data(projects: ProjectService, project_id: int, assessment_name: str = "",
                      executive_summary: str = "", include_statuses: tuple[str, ...] = ("open", "accepted")) -> ReportData:
    project = projects.get_project(project_id)
    if not project:
        raise ValidationError("Project does not exist.")
    name = validate_text(assessment_name, "Assessment name", max_len=200, allow_empty=True) or project["name"]
    summary = validate_text(executive_summary, "Executive summary", max_len=5000, allow_empty=True)
    findings = [f for f in projects.list_findings(project_id=project_id) if f["status"] in include_statuses]
    scope = [f"{t['value']} ({t['kind']})" + (f" - {t['comment']}" if t["comment"] else "") for t in projects.list_scope(project_id)]
    return ReportData(
        assessment_name=name, client_name=project["client"], project_name=project["name"],
        assessor=project["assessor"], assessment_date=project["assessment_date"], scope=scope,
        executive_summary=summary, findings=findings,
        scans=projects.list_scans(project_id=project_id, limit=200)[::-1],
        notes=projects.list_notes(project_id))


def create_project_report(projects: ProjectService, project_id: int, path: str | Path, assessment_name: str = "",
                          executive_summary: str = "") -> Path:
    data = build_report_data(projects, project_id, assessment_name, executive_summary)
    out = generate_pdf_report(data, path)
    projects.add_report_record(project_id, data.assessment_name, str(out))
    return out
