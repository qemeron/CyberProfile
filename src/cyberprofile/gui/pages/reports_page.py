"""PDF report generation page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit

from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, muted, primary_button, secondary_button
from cyberprofile.services.report_service import create_project_report
from cyberprofile.utils.errors import CyberProfileError


class ReportsPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Reports", "Generate a professional PDF report for a project: scope, executive summary, "
                         "findings with evidence and remediation, and technical details.", parent)
        ctx.data_changed.connect(self.refresh)
        card = Card("New report")
        form = QFormLayout()
        self.project = ProjectSelector(ctx, none_label="Select project...")
        self.project.currentIndexChanged.connect(self._update_preview)
        self.name = QLineEdit()
        self.name.setPlaceholderText("Defaults to the project name")
        self.summary = QPlainTextEdit()
        self.summary.setPlaceholderText("Executive summary (optional). Leave empty to generate one from the findings.")
        self.summary.setFixedHeight(100)
        form.addRow("Project", self.project)
        form.addRow("Assessment name", self.name)
        form.addRow("Executive summary", self.summary)
        card.body.addLayout(form)
        self.preview = muted("")
        card.body.addWidget(self.preview)
        row = QHBoxLayout()
        self.generate_btn = primary_button("Generate PDF...")
        self.generate_btn.clicked.connect(self.generate)
        row.addWidget(self.generate_btn)
        row.addStretch(1)
        card.body.addLayout(row)
        self.root.addWidget(card)

        self.root.addWidget(muted("Previously generated reports"))
        self.table = DataTable(["Date", "Title", "Path"], filter_placeholder="Filter reports...")
        self.table.rowActivated.connect(self.open_report)
        self.root.addWidget(self.table, 1)
        open_btn = secondary_button("Open selected report")
        open_btn.clicked.connect(lambda: self._open_selected())
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(open_btn)
        self.root.addLayout(bottom)

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        reports = self.ctx.projects.list_reports()
        self.table.set_rows([[r["created_at"], r["title"], r["path"]] for r in reports], [r["path"] for r in reports])
        self._update_preview()

    def _update_preview(self) -> None:
        project_id = self.project.project_id()
        if project_id is None:
            self.preview.setText("Select a project to see what the report will contain.")
            return
        findings = [f for f in self.ctx.projects.list_findings(project_id=project_id) if f["status"] in ("open", "accepted")]
        scope = self.ctx.projects.list_scope(project_id)
        note = "" if scope else " Warning: the project has no authorized scope entries."
        self.preview.setText(f"The report will include {len(findings)} finding(s) and {len(scope)} scope entr"
                             f"{'y' if len(scope) == 1 else 'ies'}.{note}")

    def generate(self) -> None:
        project_id = self.project.project_id()
        if project_id is None:
            self.ctx.toast("Select a project first.", "warning")
            return
        project = self.ctx.projects.get_project(project_id)
        default_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in (project or {}).get("name", "report"))
        start = Path(self.ctx.settings.export_dir or Path.home()) / f"{default_name}-report.pdf"
        path, _ = QFileDialog.getSaveFileName(self, "Save report", str(start), "PDF (*.pdf)")
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"
        name, summary = self.name.text(), self.summary.toPlainText()
        service = self.ctx.projects

        def work(progress):
            progress("Building PDF report...")
            return str(create_project_report(service, project_id, path, name, summary))

        def done(out: str) -> None:
            self.ctx.notify_changed()
            self.ctx.toast(f"Report saved to {out}", "success")
            QDesktopServices.openUrl(QUrl.fromLocalFile(out))

        self.run_task(work, done, [self.generate_btn])

    def open_report(self, path: str) -> None:
        if not Path(path).exists():
            self.ctx.toast("That file no longer exists.", "warning")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _open_selected(self) -> None:
        path = self.table.first_selected()
        if path is None:
            self.ctx.toast("Select a report first.", "warning")
            return
        try:
            self.open_report(path)
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
