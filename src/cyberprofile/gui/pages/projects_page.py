"""Projects, clients, authorized scope, notes, findings and history."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
                               QPlainTextEdit, QSplitter, QTabWidget, QVBoxLayout, QWidget)

from cyberprofile.core.severity import SEVERITY_ORDER
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import (DataTable, ProjectSelector, ask_form, danger_button, muted, primary_button,
                                      secondary_button)
from cyberprofile.services.project_service import FINDING_STATUSES, PROJECT_STATUSES
from cyberprofile.utils.errors import CyberProfileError
from cyberprofile.utils.export import FINDING_HEADERS, export_csv, export_json, findings_to_rows

MODULES = ["osint", "email", "scanner", "web", "cve"]


def _pretty(status: str) -> str:
    return status.replace("_", " ").capitalize()


class ProjectsPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Projects & Clients", "Manage assessment projects, clients, authorized scope, notes, "
                         "findings and history. Data is stored locally in SQLite.", parent)
        ctx.data_changed.connect(self.refresh_all)

        top = QHBoxLayout()
        top.addWidget(QLabel("Working project"))
        self.current = ProjectSelector(ctx, none_label="All projects", include_archived=True)
        self.current.currentIndexChanged.connect(self.refresh_all)
        top.addWidget(self.current)
        top.addStretch(1)
        self.root.addLayout(top)

        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)
        self._build_projects_tab()
        self._build_clients_tab()
        self._build_scope_tab()
        self._build_notes_tab()
        self._build_findings_tab()
        self._build_history_tab()

    # ---------------------------------------------------------------- helpers
    def on_show(self) -> None:
        self.refresh_all()

    def refresh_all(self) -> None:
        self.refresh_projects()
        self.refresh_clients()
        self.refresh_scope()
        self.refresh_notes()
        self.refresh_findings()
        self.refresh_history()

    def _guard(self, action) -> None:
        try:
            action()
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")

    def _require_project(self) -> int | None:
        project_id = self.current.project_id()
        if project_id is None:
            self.ctx.toast("Choose a working project (top of the page) first.", "warning")
        return project_id

    def _confirm(self, title: str, text: str) -> bool:
        return QMessageBox.question(self, title, text) == QMessageBox.Yes

    # --------------------------------------------------------------- projects
    def _build_projects_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        bar = QHBoxLayout()
        new_btn = primary_button("New project")
        new_btn.clicked.connect(self.new_project)
        self.status_combo = QComboBox()
        for status in PROJECT_STATUSES:
            self.status_combo.addItem(_pretty(status), status)
        apply_btn = secondary_button("Set status")
        apply_btn.clicked.connect(self.set_status)
        open_btn = secondary_button("Open scope")
        open_btn.clicked.connect(self.open_scope)
        delete_btn = danger_button("Delete")
        delete_btn.clicked.connect(self.delete_project)
        for widget in (new_btn, self.status_combo, apply_btn, open_btn):
            bar.addWidget(widget)
        bar.addStretch(1)
        bar.addWidget(delete_btn)
        layout.addLayout(bar)
        self.projects_table = DataTable(["Name", "Client", "Status", "Assessment date", "Scope", "Scans", "Findings"],
                                        filter_placeholder="Search projects...")
        self.projects_table.rowActivated.connect(lambda p: self._select_project(p["id"]))
        layout.addWidget(self.projects_table, 1)
        self.tabs.addTab(tab, "Projects")

    def refresh_projects(self) -> None:
        projects = self.ctx.projects.list_projects()
        rows = [[p["name"], p["client"], _pretty(p["status"]), p["assessment_date"], p["scope_count"], p["scan_count"],
                 p["finding_count"]] for p in projects]
        self.projects_table.set_rows(rows, projects)

    def new_project(self) -> None:
        clients = [("(none)", None)] + [(c["name"], c["id"]) for c in self.ctx.projects.list_clients()]
        values = ask_form(self, "New project", [
            {"key": "name", "label": "Project name", "placeholder": "Q1 external assessment"},
            {"key": "client_id", "label": "Client", "kind": "combo", "options": clients},
            {"key": "assessor", "label": "Assessor"},
            {"key": "date", "label": "Assessment date", "value": date.today().isoformat()},
            {"key": "status", "label": "Status", "kind": "combo",
             "options": [(_pretty(s), s) for s in PROJECT_STATUSES], "value": "planned"},
            {"key": "description", "label": "Description", "kind": "text"},
        ], "Create")
        if values is None:
            return

        def create() -> None:
            self.ctx.projects.create_project(values["name"], values["client_id"], values["description"],
                                             values["assessor"], values["date"], values["status"])
            self.ctx.notify_changed()
            self.ctx.toast("Project created.", "success")

        self._guard(create)

    def _selected_project(self) -> dict | None:
        project = self.projects_table.first_selected()
        if project is None:
            self.ctx.toast("Select a project first.", "warning")
        return project

    def _select_project(self, project_id: int) -> None:
        index = self.current.findData(project_id)
        if index >= 0:
            self.current.setCurrentIndex(index)

    def open_scope(self) -> None:
        project = self._selected_project()
        if project:
            self._select_project(project["id"])
            self.tabs.setCurrentIndex(2)

    def set_status(self) -> None:
        project = self._selected_project()
        if project:
            self._guard(lambda: (self.ctx.projects.update_project_status(project["id"], self.status_combo.currentData()),
                                 self.ctx.notify_changed()))

    def delete_project(self) -> None:
        project = self._selected_project()
        if project and self._confirm("Delete project", f"Delete '{project['name']}' with all its scope, notes, findings "
                                     "and history? This cannot be undone."):
            self._guard(lambda: (self.ctx.projects.delete_project(project["id"]), self.ctx.notify_changed()))

    # ---------------------------------------------------------------- clients
    def _build_clients_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        bar = QHBoxLayout()
        new_btn = primary_button("New client")
        new_btn.clicked.connect(self.new_client)
        delete_btn = danger_button("Delete")
        delete_btn.clicked.connect(self.delete_client)
        bar.addWidget(new_btn)
        bar.addWidget(muted("Store only the minimum needed: a business name and a business contact label. "
                            "Never enter passwords or personal data."), 1)
        bar.addWidget(delete_btn)
        layout.addLayout(bar)
        self.clients_table = DataTable(["Name", "Contact", "Created"], filter_placeholder="Search clients...")
        layout.addWidget(self.clients_table, 1)
        self.tabs.addTab(tab, "Clients")

    def refresh_clients(self) -> None:
        clients = self.ctx.projects.list_clients()
        self.clients_table.set_rows([[c["name"], c["contact"], c["created_at"]] for c in clients], clients)

    def new_client(self) -> None:
        values = ask_form(self, "New client", [
            {"key": "name", "label": "Client / organisation"},
            {"key": "contact", "label": "Business contact label", "placeholder": "e.g. IT security team"},
        ], "Create")
        if values is None:
            return

        def create() -> None:
            self.ctx.projects.create_client(values["name"], values["contact"])
            self.ctx.notify_changed()
            self.ctx.toast("Client created.", "success")

        self._guard(create)

    def delete_client(self) -> None:
        client = self.clients_table.first_selected()
        if not client:
            self.ctx.toast("Select a client first.", "warning")
            return
        if self._confirm("Delete client", f"Delete client '{client['name']}'? Its projects are kept."):
            self._guard(lambda: (self.ctx.projects.delete_client(client["id"]), self.ctx.notify_changed()))

    # ------------------------------------------------------------------ scope
    def _build_scope_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        layout.addWidget(muted("The authorized scope limits what active modules may test for this project. Add domains "
                               "(subdomains are included), IP addresses or CIDR networks you have permission to assess."))
        bar = QHBoxLayout()
        self.scope_value = QLineEdit()
        self.scope_value.setPlaceholderText("example.com   |   203.0.113.10   |   10.0.0.0/24")
        self.scope_comment = QLineEdit()
        self.scope_comment.setPlaceholderText("comment (optional)")
        add_btn = primary_button("Add to scope")
        add_btn.clicked.connect(self.add_scope)
        self.scope_value.returnPressed.connect(self.add_scope)
        remove_btn = danger_button("Remove")
        remove_btn.clicked.connect(self.remove_scope)
        bar.addWidget(self.scope_value, 2)
        bar.addWidget(self.scope_comment, 1)
        bar.addWidget(add_btn)
        bar.addWidget(remove_btn)
        layout.addLayout(bar)
        self.scope_table = DataTable(["Type", "Value", "Comment"], filter_placeholder="Filter scope...")
        layout.addWidget(self.scope_table, 1)
        self.tabs.addTab(tab, "Authorized scope")

    def refresh_scope(self) -> None:
        project_id = self.current.project_id()
        entries = self.ctx.projects.list_scope(project_id) if project_id is not None else []
        self.scope_table.set_rows([[e["kind"], e["value"], e["comment"]] for e in entries], entries)

    def add_scope(self) -> None:
        project_id = self._require_project()
        if project_id is None:
            return

        def add() -> None:
            self.ctx.projects.add_scope_target(project_id, self.scope_value.text(), self.scope_comment.text())
            self.scope_value.clear()
            self.scope_comment.clear()
            self.ctx.notify_changed()

        self._guard(add)

    def remove_scope(self) -> None:
        entry = self.scope_table.first_selected()
        if not entry:
            self.ctx.toast("Select a scope entry first.", "warning")
            return
        self._guard(lambda: (self.ctx.projects.remove_scope_target(entry["id"]), self.ctx.notify_changed()))

    # ------------------------------------------------------------------ notes
    def _build_notes_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        bar = QHBoxLayout()
        add_btn = primary_button("Add note")
        add_btn.clicked.connect(self.add_note)
        delete_btn = danger_button("Delete note")
        delete_btn.clicked.connect(self.delete_note)
        bar.addWidget(add_btn)
        bar.addStretch(1)
        bar.addWidget(delete_btn)
        layout.addLayout(bar)
        self.notes_table = DataTable(["Title", "Created"], filter_placeholder="Search notes...")
        self.notes_table.selectionChanged.connect(self._show_note)
        self.note_view = QPlainTextEdit()
        self.note_view.setReadOnly(True)
        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self.notes_table)
        splitter.addWidget(self.note_view)
        splitter.setSizes([360, 540])
        layout.addWidget(splitter, 1)
        self.tabs.addTab(tab, "Notes")

    def refresh_notes(self) -> None:
        project_id = self.current.project_id()
        notes = self.ctx.projects.list_notes(project_id) if project_id is not None else []
        self.notes_table.set_rows([[n["title"], n["created_at"]] for n in notes], notes)
        self.note_view.clear()

    def _show_note(self) -> None:
        note = self.notes_table.first_selected()
        if note:
            self.note_view.setPlainText(note["body"])

    def add_note(self) -> None:
        project_id = self._require_project()
        if project_id is None:
            return
        values = ask_form(self, "Add assessment note", [
            {"key": "title", "label": "Title"},
            {"key": "body", "label": "Note", "kind": "text"},
        ], "Add")
        if values:
            self._guard(lambda: (self.ctx.projects.add_note(project_id, values["title"], values["body"]),
                                 self.ctx.notify_changed()))

    def delete_note(self) -> None:
        note = self.notes_table.first_selected()
        if note and self._confirm("Delete note", f"Delete note '{note['title']}'?"):
            self._guard(lambda: (self.ctx.projects.delete_note(note["id"]), self.ctx.notify_changed()))

    # --------------------------------------------------------------- findings
    def _build_findings_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        bar = QHBoxLayout()
        self.sev_filter = QComboBox()
        self.sev_filter.addItem("All severities", "")
        for sev in reversed(SEVERITY_ORDER):
            self.sev_filter.addItem(sev.label, sev.value)
        self.sev_filter.currentIndexChanged.connect(self.refresh_findings)
        self.finding_status = QComboBox()
        for status in FINDING_STATUSES:
            self.finding_status.addItem(_pretty(status), status)
        apply_btn = secondary_button("Set status")
        apply_btn.clicked.connect(self.set_finding_status)
        csv_btn = secondary_button("Export CSV")
        csv_btn.clicked.connect(lambda: self.export_findings("csv"))
        json_btn = secondary_button("Export JSON")
        json_btn.clicked.connect(lambda: self.export_findings("json"))
        delete_btn = danger_button("Delete")
        delete_btn.clicked.connect(self.delete_finding)
        for widget in (self.sev_filter, self.finding_status, apply_btn, csv_btn, json_btn):
            bar.addWidget(widget)
        bar.addStretch(1)
        bar.addWidget(delete_btn)
        layout.addLayout(bar)
        self.findings_table = DataTable(["Severity", "Title", "Target", "Module", "Status", "Date"], severity_column=0,
                                        filter_placeholder="Search findings...")
        self.findings_table.selectionChanged.connect(self._show_finding)
        self.finding_view = QPlainTextEdit()
        self.finding_view.setReadOnly(True)
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.findings_table)
        splitter.addWidget(self.finding_view)
        splitter.setSizes([320, 180])
        layout.addWidget(splitter, 1)
        self.tabs.addTab(tab, "Findings")

    def refresh_findings(self) -> None:
        findings = self.ctx.projects.list_findings(project_id=self.current.project_id(),
                                                   severity=self.sev_filter.currentData() or "")
        rows = [[f["severity"], f["title"], f["target"], f["module"], _pretty(f["status"]), f["created_at"]] for f in findings]
        self.findings_table.set_rows(rows, findings)
        self.finding_view.clear()

    def _show_finding(self) -> None:
        finding = self.findings_table.first_selected()
        if not finding:
            return
        text = [finding["title"], f"{finding['severity'].capitalize()} | {finding['target']} | {_pretty(finding['status'])}", ""]
        for label, key in (("DESCRIPTION", "description"), ("EVIDENCE", "evidence"), ("REMEDIATION", "remediation")):
            if finding[key]:
                text += [label, finding[key], ""]
        self.finding_view.setPlainText("\n".join(text))

    def set_finding_status(self) -> None:
        selected = self.findings_table.selected_payloads()
        if not selected:
            self.ctx.toast("Select a finding first.", "warning")
            return
        status = self.finding_status.currentData()

        def apply() -> None:
            for finding in selected:
                self.ctx.projects.update_finding_status(finding["id"], status)
            self.ctx.notify_changed()

        self._guard(apply)

    def delete_finding(self) -> None:
        selected = self.findings_table.selected_payloads()
        if selected and self._confirm("Delete findings", f"Delete {len(selected)} selected finding(s)?"):
            def remove() -> None:
                for finding in selected:
                    self.ctx.projects.delete_finding(finding["id"])
                self.ctx.notify_changed()

            self._guard(remove)

    def export_findings(self, fmt: str) -> None:
        findings = self.ctx.projects.list_findings(project_id=self.current.project_id(),
                                                   severity=self.sev_filter.currentData() or "")
        if not findings:
            self.ctx.toast("There are no findings to export.", "warning")
            return
        start = Path(self.ctx.settings.export_dir or Path.home()) / f"findings.{fmt}"
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", str(start), f"{fmt.upper()} (*.{fmt})")
        if not path:
            return

        def write() -> None:
            if fmt == "csv":
                export_csv(path, FINDING_HEADERS, findings_to_rows(findings))
            else:
                export_json(path, findings)
            self.ctx.toast(f"Exported to {path}", "success")

        self._guard(write)

    # ---------------------------------------------------------------- history
    def _build_history_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 10, 0, 0)
        bar = QHBoxLayout()
        self.module_filter = QComboBox()
        self.module_filter.addItem("All modules", "")
        for module in MODULES:
            self.module_filter.addItem(module.capitalize(), module)
        self.module_filter.currentIndexChanged.connect(self.refresh_history)
        view_btn = secondary_button("View details")
        view_btn.clicked.connect(self.view_scan)
        delete_btn = danger_button("Delete entry")
        delete_btn.clicked.connect(self.delete_scan)
        bar.addWidget(self.module_filter)
        bar.addWidget(view_btn)
        bar.addStretch(1)
        bar.addWidget(delete_btn)
        layout.addLayout(bar)
        self.history_table = DataTable(["Date", "Module", "Target", "Profile", "Status", "Summary"],
                                       filter_placeholder="Search history...")
        self.history_table.rowActivated.connect(self._open_scan)
        layout.addWidget(self.history_table, 1)
        self.tabs.addTab(tab, "History")

    def refresh_history(self) -> None:
        scans = self.ctx.projects.list_scans(project_id=self.current.project_id(),
                                             module=self.module_filter.currentData() or "")
        rows = [[s["started_at"], s["module"], s["target"], s["profile"], s["status"], s["summary"]] for s in scans]
        self.history_table.set_rows(rows, [s["id"] for s in scans])

    def view_scan(self) -> None:
        scan_id = self.history_table.first_selected()
        if scan_id is None:
            self.ctx.toast("Select a history entry first.", "warning")
            return
        self._open_scan(scan_id)

    def _open_scan(self, scan_id: int) -> None:
        stored = self.ctx.projects.get_scan(scan_id)
        if not stored:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(f"{stored['module'].capitalize()} - {stored['target']}")
        dialog.resize(760, 560)
        editor = QPlainTextEdit()
        editor.setReadOnly(True)
        editor.setObjectName("Mono")
        editor.setPlainText(json.dumps(stored["result"], indent=2, default=str))
        layout = QVBoxLayout(dialog)
        layout.addWidget(editor)
        dialog.exec()

    def delete_scan(self) -> None:
        scan_id = self.history_table.first_selected()
        if scan_id is None:
            self.ctx.toast("Select a history entry first.", "warning")
            return
        if self._confirm("Delete history entry", "Delete this entry? Findings created from it are kept."):
            self._guard(lambda: (self.ctx.projects.delete_scan(scan_id), self.ctx.notify_changed()))
