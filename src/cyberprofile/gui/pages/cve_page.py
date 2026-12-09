"""CVE intelligence page."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QSplitter, QTextBrowser
from PySide6.QtCore import Qt

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import parse_severity
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import (Card, DataTable, ProjectSelector, html_escape, muted, primary_button,
                                      secondary_button, warning_label)
from cyberprofile.services.cve_service import run_cve_search
from cyberprofile.utils.errors import CyberProfileError
from cyberprofile.utils.export import export_json


class CvePage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "CVE Intelligence", "Search the NVD database by CVE ID, keyword, or product and version.",
                         parent)
        self.records: list[dict] = []
        self.result: ModuleResult | None = None
        self.root.addWidget(warning_label(
            "Matches are candidates, not confirmed vulnerabilities. A keyword hit only means an advisory mentions your "
            "search terms; a CPE match only means the product/version appears in NVD's affected list. Verify on the "
            "target before reporting."))

        card = Card("Search")
        form = QFormLayout()
        self.query = QLineEdit()
        self.query.setPlaceholderText("CVE-2021-44228   or   keyword such as  openssl heartbleed")
        self.query.returnPressed.connect(self.start)
        form.addRow("CVE ID or keyword", self.query)
        match_row = QHBoxLayout()
        self.vendor = QLineEdit()
        self.vendor.setPlaceholderText("vendor (e.g. apache)")
        self.product = QLineEdit()
        self.product.setPlaceholderText("product (e.g. http_server)")
        self.version = QLineEdit()
        self.version.setPlaceholderText("version (e.g. 2.4.49)")
        for edit in (self.vendor, self.product, self.version):
            match_row.addWidget(edit)
        form.addRow("Product matching", match_row)
        card.body.addLayout(form)
        card.body.addWidget(muted("Vendor + product + version uses NVD's CPE matching. With only a product, results are "
                                  "keyword matches checked locally against the version."))
        row = QHBoxLayout()
        self.run_btn = primary_button("Search NVD")
        self.run_btn.clicked.connect(self.start)
        self.export_btn = secondary_button("Export JSON")
        self.export_btn.clicked.connect(self.export)
        row.addWidget(self.run_btn)
        row.addWidget(self.export_btn)
        row.addStretch(1)
        card.body.addLayout(row)
        self.root.addWidget(card)

        self.table = DataTable(["CVE", "Severity", "CVSS", "Published", "Match basis", "Description"],
                               severity_column=1, filter_placeholder="Filter results...")
        self.table.selectionChanged.connect(self._show_detail)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setSizes([280, 220])
        self.root.addWidget(splitter, 1)

        add_row = QHBoxLayout()
        add_row.addStretch(1)
        self.add_project = ProjectSelector(ctx, none_label="Select project...")
        self.add_btn = secondary_button("Add selected to project as unverified finding")
        self.add_btn.clicked.connect(self.add_to_project)
        add_row.addWidget(self.add_project)
        add_row.addWidget(self.add_btn)
        self.root.addLayout(add_row)

    # ---------------------------------------------------------------- search
    def start(self) -> None:
        query, vendor, product, version = (w.text().strip() for w in (self.query, self.vendor, self.product, self.version))
        settings = self.ctx.settings

        def work(progress):
            return run_cve_search(query, settings, vendor=vendor, product=product, version=version, progress=progress)

        def done(result: ModuleResult) -> None:
            self.result = result
            self.records = result.data["records"]
            rows = [[r["cve_id"], r["severity"], "" if r["cvss_score"] is None else r["cvss_score"],
                     r["published"][:10], r["match_label"], r["description"][:140].replace("\n", " ")]
                    for r in self.records]
            self.table.set_rows(rows, self.records)
            self.detail.setHtml("<p>Select a CVE to see details.</p>")
            self.store_result(result, None)
            self.ctx.toast(result.summary, "success" if self.records else "warning")

        self.run_task(work, done, [self.run_btn])

    def _show_detail(self) -> None:
        record = self.table.first_selected()
        if not record:
            return
        refs = "".join(f'<li><a href="{html_escape(u)}" style="color:#A78BFA">{html_escape(u)}</a></li>'
                       for u in record["references"][:15] if u.startswith(("http://", "https://")))
        cwe = ", ".join(record["weaknesses"]) or "n/a"
        score = "n/a" if record["cvss_score"] is None else f"{record['cvss_score']} ({record['cvss_version']})"
        self.detail.setHtml(
            f"<h3>{html_escape(record['cve_id'])}</h3>"
            f"<p><b>Severity:</b> {html_escape(record['severity'].capitalize())} &nbsp; <b>CVSS:</b> {html_escape(score)}"
            f" &nbsp; <b>Published:</b> {html_escape(record['published'][:10])}</p>"
            f"<p><b>Vector:</b> {html_escape(record['vector'] or 'n/a')}<br><b>Weakness:</b> {html_escape(cwe)}</p>"
            f"<p style='color:#FBBF24'><b>Match basis:</b> {html_escape(record['match_label'])}</p>"
            f"<p>{html_escape(record['description'])}</p><p><b>References</b></p><ul>{refs}</ul>")

    # ------------------------------------------------------------------ actions
    def add_to_project(self) -> None:
        project_id = self.add_project.project_id()
        selected = self.table.selected_payloads()
        if project_id is None:
            self.ctx.toast("Select a project first.", "warning")
            return
        if not selected:
            self.ctx.toast("Select one or more CVEs in the table.", "warning")
            return
        subject = self.product.text().strip() or self.query.text().strip() or "searched product"
        findings = [
            Finding("cve", subject, f"Potential vulnerability candidate: {r['cve_id']} (unverified)",
                    parse_severity(r["severity"]),
                    f"{r['description'][:900]}\n\nMatch basis: {r['match_label']}. This CVE has NOT been confirmed on "
                    "the target; it was matched from public NVD data.",
                    f"CVSS {r['cvss_score']} {r['vector']}; published {r['published'][:10]}",
                    "Verify the affected version and configuration on the target, then apply vendor patches or "
                    "mitigations.", (r["references"] or [""])[0])
            for r in selected
        ]
        try:
            self.ctx.projects.add_findings(findings, project_id)
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
            return
        self.ctx.notify_changed()
        self.ctx.toast(f"Added {len(findings)} unverified finding(s) to the project.", "success")

    def export(self) -> None:
        if not self.result:
            self.ctx.toast("Run a search first.", "warning")
            return
        start = Path(self.ctx.settings.export_dir or Path.home()) / "cve-results.json"
        path, _ = QFileDialog.getSaveFileName(self, "Export CVE results", str(start), "JSON (*.json)")
        if not path:
            return
        try:
            export_json(path, self.result.to_dict())
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
        else:
            self.ctx.toast(f"Exported to {path}", "success")
