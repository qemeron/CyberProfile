"""OSINT page with platform tabs, username intelligence and cross-platform search."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QTabWidget,
                               QVBoxLayout, QWidget)

from cyberprofile.core.models import ModuleResult
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, consent_checkbox, muted, primary_button, secondary_button
from cyberprofile.security.osint_platforms.registry import PLATFORMS, platform_keys_for_tab
from cyberprofile.services.osint_service import run_cross_platform_search, run_osint, run_username_search
from cyberprofile.utils.errors import AuthorizationError, CyberProfileError
from cyberprofile.utils.export import export_csv, export_json
from cyberprofile.utils.validators import validate_domain

TABS = ["All Platforms","Facebook","Instagram","TikTok","YouTube","X / Twitter","Reddit","GitHub","Discord","Telegram","Twitch","Pinterest","LinkedIn","Snapchat","Other Platforms"]


def format_osint(result: ModuleResult) -> str:
    meta = result.data.get("metadata", {})
    dns = result.data.get("dns", {})
    lines = [result.summary, "", f"Domain: {result.target}"]
    if meta.get("registrar"): lines.append(f"Registrar: {meta['registrar']}")
    for key, label in (("created", "Created"), ("expires", "Expires"), ("dnssec", "DNSSEC")):
        if meta.get(key): lines.append(f"{label}: {meta[key]}")
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"):
        values = dns.get(rtype, [])
        if values:
            lines += ["", f"{rtype} records:"] + [f"  {v}" for v in values]
    subs = result.data.get("subdomains", [])
    if subs:
        lines += ["", f"Subdomains from certificate transparency ({len(subs)}):"] + [f"  {s}" for s in subs[:300]]
        if len(subs) > 300: lines.append(f"  ... {len(subs) - 300} more")
    if result.errors:
        lines += ["", "Warnings:"] + [f"  - {e}" for e in result.errors]
    return "\n".join(lines)


class OsintPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "OSINT", "Public-source intelligence: domain reconnaissance, username checks, and cross-platform search. "
                         "Only public data is used; no login/CAPTCHA bypass.", parent)
        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)
        self._build_domain_tab()
        self._build_username_tabs()
        self._build_cross_tab()
        self.username_tables: list[DataTable] = []

    def _build_domain_tab(self):
        tab = QWidget(); layout = QVBoxLayout(tab)
        card = Card("Domain reconnaissance (passive)")
        form = QFormLayout()
        self.domain = QLineEdit(); self.domain.setPlaceholderText("example.com")
        self.project = ProjectSelector(self.ctx)
        form.addRow("Domain", self.domain); form.addRow("Project", self.project)
        card.body.addLayout(form)
        options = QHBoxLayout()
        self.chk_reg = QCheckBox("Registration (RDAP/WHOIS)"); self.chk_reg.setChecked(True)
        self.chk_subs = QCheckBox("Subdomains (CT logs)"); self.chk_subs.setChecked(True)
        self.chk_resolve = QCheckBox("Resolve subdomains (DNS)")
        for b in (self.chk_reg,self.chk_subs,self.chk_resolve): options.addWidget(b)
        options.addStretch(1); card.body.addLayout(options)
        self.domain_consent = consent_checkbox("I am authorized to assess this domain (or it is my own).")
        card.body.addWidget(self.domain_consent)
        row = QHBoxLayout()
        self.domain_run = primary_button("Run domain OSINT"); self.domain_run.clicked.connect(self.start_domain)
        row.addWidget(self.domain_run); row.addWidget(muted("Passive public sources only."), 1)
        card.body.addLayout(row); layout.addWidget(card)
        self.domain_output = QLineEdit(); self.domain_output.setReadOnly(True); self.domain_output.setPlaceholderText("Result summary will appear in toast/history; full data saved to history.")
        layout.addWidget(muted("Domain results are saved to project history as structured findings/data."))
        layout.addStretch(1)
        self.tabs.addTab(tab, "Domain / DNS")

    def _build_username_tabs(self):
        # A single username-intel container with platform subtabs
        container = QWidget(); v = QVBoxLayout(container)
        top = Card("Username Intelligence")
        form = QFormLayout()
        self.username = QLineEdit(); self.username.setPlaceholderText("username (e.g. johndoe)")
        form.addRow("Username / nick", self.username)
        top.body.addLayout(form)
        self.username_note = muted("Checks public profile URLs only. Same/similar nicknames DO NOT prove identity. No login/CAPTCHA bypass.")
        top.body.addWidget(self.username_note)
        row = QHBoxLayout()
        self.user_run = primary_button("Search selected platform tab")
        self.user_run_all = secondary_button("Search ALL platforms")
        self.user_export = secondary_button("Export table CSV")
        self.user_open = secondary_button("Open selected URL")
        self.user_copy = secondary_button("Copy selected URL")
        for b in (self.user_run, self.user_run_all, self.user_open, self.user_copy, self.user_export): row.addWidget(b)
        row.addStretch(1); top.body.addLayout(row)
        v.addWidget(top)
        self.platform_tabs = QTabWidget()
        self.platform_tables = {}
        for name in TABS:
            t = QWidget(); tl = QVBoxLayout(t)
            info = muted(self._tab_info(name))
            table = DataTable(["Platform","Username","Status","Confidence","URL","Detail"], filter_placeholder="Filter results...")
            table.view.doubleClicked.connect(lambda _idx, tbl=table: self._open_table_url(tbl))
            tl.addWidget(info); tl.addWidget(table, 1)
            self.platform_tabs.addTab(t, name)
            self.platform_tables[name] = table
        v.addWidget(self.platform_tabs, 1)
        self.tabs.addTab(container, "Username Intelligence")

    def _build_cross_tab(self):
        tab = QWidget(); layout = QVBoxLayout(tab)
        card = Card("Cross-Platform Search")
        form = QFormLayout()
        self.cross_query = QLineEdit(); self.cross_query.setPlaceholderText("nick / username / public name")
        form.addRow("Query", self.cross_query)
        card.body.addLayout(form)
        card.body.addWidget(muted("For usernames: checks public profile URLs. For names: returns public search links only (no identity confirmation)."))
        row = QHBoxLayout()
        self.cross_run = primary_button("Run cross-platform search")
        self.cross_export = secondary_button("Export JSON")
        self.cross_open = secondary_button("Open selected URL")
        for b in (self.cross_run, self.cross_export, self.cross_open): row.addWidget(b)
        row.addStretch(1); card.body.addLayout(row)
        layout.addWidget(card)
        self.cross_table = DataTable(["Platform","Status","Confidence","URL","Detail"], filter_placeholder="Filter results...")
        self.cross_table.view.doubleClicked.connect(lambda _i: self._open_table_url(self.cross_table))
        layout.addWidget(self.cross_table, 1)
        self.tabs.addTab(tab, "Cross-Platform Search")
        self.cross_run.clicked.connect(self.start_cross)
        self.cross_export.clicked.connect(self.export_cross)
        self.cross_open.clicked.connect(lambda: self._open_table_url(self.cross_table))
        self.user_run.clicked.connect(lambda: self.start_username(all_platforms=False))
        self.user_run_all.clicked.connect(lambda: self.start_username(all_platforms=True))
        self.user_export.clicked.connect(self.export_username_csv)
        self.user_open.clicked.connect(self._open_selected_username_url)
        self.user_copy.clicked.connect(self._copy_selected_username_url)

    def _tab_info(self, name: str) -> str:
        key = name.lower()
        if key == "discord":
            return "Discord: public-only. No reliable public profile URL by username; this tab shows limitation/status only."
        if key == "telegram":
            return "Telegram: public username page check only (t.me/<username>)."
        return f"Public profile URL checks for {name} platforms. Results may be inconclusive when platforms block automated access."

    def start_domain(self):
        try:
            domain = validate_domain(self.domain.text())
            if not self.domain_consent.isChecked():
                raise AuthorizationError("Confirm that you are authorized to assess this domain.")
            project_id = self.project.project_id()
            self.ensure_in_scope(domain, project_id)
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error"); return
        settings = self.ctx.settings
        reg, subs, resolve = self.chk_reg.isChecked(), self.chk_subs.isChecked(), self.chk_resolve.isChecked()
        def work(progress):
            return run_osint(domain, settings, include_registration=reg, include_subdomains=subs, resolve_subs=resolve, progress=progress)
        def done(result: ModuleResult):
            self.domain_output.setText(result.summary)
            self.store_result(result, project_id)
            self.ctx.toast("OSINT complete - saved to history.", "success")
        self.run_task(work, done, [self.domain_run])

    def start_username(self, *, all_platforms: bool):
        username = self.username.text().strip().lstrip('@')
        if not username:
            self.ctx.toast("Enter a username.", "warning"); return
        tab_name = "All Platforms" if all_platforms else self.platform_tabs.tabText(self.platform_tabs.currentIndex())
        keys = platform_keys_for_tab(tab_name)
        def work(progress):
            return run_username_search(username, self.ctx.settings, platforms=keys, progress=progress)
        def done(result: ModuleResult):
            rows = result.data.get("rows", [])
            table = self.platform_tables.get(tab_name) or self.platform_tables["All Platforms"]
            table.set_rows([[r.get("platform"), r.get("username"), r.get("status"), r.get("confidence",""), r.get("url",""), r.get("detail","")] for r in rows], rows)
            # also fill All Platforms when searching all
            if tab_name == "All Platforms":
                pass
            self.store_result(result, None)
            self.ctx.toast(result.summary, "success")
        self.run_task(work, done, [self.user_run, self.user_run_all])

    def start_cross(self):
        query = self.cross_query.text().strip()
        if not query:
            self.ctx.toast("Enter a query.", "warning"); return
        def work(progress):
            return run_cross_platform_search(query, self.ctx.settings, progress=progress)
        def done(result: ModuleResult):
            self._last_cross = result
            rows = result.data.get("results", [])
            self.cross_table.set_rows([[r.get("platform"), r.get("status"), r.get("confidence",""), r.get("url",""), r.get("detail","")] for r in rows], rows)
            self.store_result(result, None)
            self.ctx.toast(result.summary, "success")
        self.run_task(work, done, [self.cross_run])

    def _open_table_url(self, table: DataTable):
        row = table.first_selected()
        if not row:
            self.ctx.toast("Select a row first.", "warning"); return
        url = row.get("url") if isinstance(row, dict) else None
        if not url:
            self.ctx.toast("No URL for selected row.", "warning"); return
        QDesktopServices.openUrl(QUrl(url))

    def _open_selected_username_url(self):
        tab_name = self.platform_tabs.tabText(self.platform_tabs.currentIndex())
        self._open_table_url(self.platform_tables[tab_name])

    def _copy_selected_username_url(self):
        tab_name = self.platform_tabs.tabText(self.platform_tabs.currentIndex())
        row = self.platform_tables[tab_name].first_selected()
        if not row or not row.get("url"):
            self.ctx.toast("Select a row with URL.", "warning"); return
        from PySide6.QtWidgets import QApplication
        QApplication.clipboard().setText(row["url"])
        self.ctx.toast("URL copied.", "success")

    def export_username_csv(self):
        tab_name = self.platform_tabs.tabText(self.platform_tabs.currentIndex())
        table = self.platform_tables[tab_name]
        rows = table.rows()
        if not rows:
            self.ctx.toast("No rows to export.", "warning"); return
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", str(Path.home()/f"osint-{tab_name.lower().replace(' ','-')}.csv"), "CSV (*.csv)")
        if not path: return
        export_csv(path, ["Platform","Username","Status","Confidence","URL","Detail"], rows)
        self.ctx.toast(f"Exported to {path}", "success")

    def export_cross(self):
        result = getattr(self, '_last_cross', None)
        if not result:
            self.ctx.toast("No cross-platform result to export.", "warning"); return
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", str(Path.home()/"cross-platform-osint.json"), "JSON (*.json)")
        if not path: return
        export_json(path, result.to_dict())
        self.ctx.toast(f"Exported to {path}", "success")
