"""Network scanner page: scan, visualisation, inventory and history."""

from __future__ import annotations

from PySide6.QtWidgets import (QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QTabWidget,
                               QVBoxLayout, QWidget)

from cyberprofile.core.authorization import check_scan_target
from cyberprofile.core.models import ModuleResult
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import (Card, DataTable, ImageLabel, ProjectSelector, ResultPanel, consent_checkbox,
                                      muted, primary_button, secondary_button)
from cyberprofile.reports.charts import bars_png, donut_png
from cyberprofile.security.nmap_runner import PROFILES, find_nmap
from cyberprofile.services.scan_service import run_scan
from cyberprofile.utils.errors import CyberProfileError, DependencyError
from cyberprofile.utils.validators import validate_port_spec


def format_scan(result: ModuleResult) -> str:
    lines = [result.summary, "", f"Command: nmap {result.data.get('command', '')}", ""]
    for host in result.data.get("hosts", []):
        names = f" ({', '.join(host['hostnames'])})" if host.get("hostnames") else ""
        lines.append(f"{host['address']}{names} - {host['status']}")
        for port in host.get("ports", []):
            if port["state"] == "open":
                banner = " ".join(x for x in (port.get("product"), port.get("version"), port.get("extrainfo")) if x)
                lines.append(f"    {port['port']}/{port['protocol']:<4} {port.get('service', ''):<14} {banner}")
    if result.errors:
        lines += ["", "Warnings:"] + [f"  - {e}" for e in result.errors]
    return "\n".join(lines)


class ScannerPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Network Scanner", "Authorized Nmap scans using safe profiles. One host or one "
                         "explicitly authorized network at a time; no scripts, no exploits.", parent)
        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)

        # ---- Scan tab
        scan_tab = QWidget()
        scan_layout = QVBoxLayout(scan_tab)
        scan_layout.setContentsMargins(0, 10, 0, 0)
        card = Card("Scan configuration")
        form = QFormLayout()
        self.target = QLineEdit()
        self.target.setPlaceholderText("192.168.1.10   or   192.168.1.0/24   or   host.example.com")
        self.profile = QComboBox()
        for key, profile in PROFILES.items():
            self.profile.addItem(profile.label, key)
        self.profile.currentIndexChanged.connect(self._profile_changed)
        self.profile_info = muted("")
        self.ports = QLineEdit()
        self.ports.setPlaceholderText("22,80,443 or 1-1024")
        self.project = ProjectSelector(ctx)
        form.addRow("Target", self.target)
        form.addRow("Profile", self.profile)
        form.addRow("", self.profile_info)
        form.addRow("Ports", self.ports)
        form.addRow("Project", self.project)
        card.body.addLayout(form)
        self.nmap_status = QLabel("")
        card.body.addWidget(self.nmap_status)
        self.consent = consent_checkbox("I confirm I am authorized to scan this target. Scanning systems without "
                                        "permission may be illegal.")
        card.body.addWidget(self.consent)
        row = QHBoxLayout()
        self.run_btn = primary_button("Start scan")
        self.run_btn.clicked.connect(self.start)
        row.addWidget(self.run_btn)
        row.addWidget(muted("Public networks are refused unless listed in the project's authorized scope."), 1)
        card.body.addLayout(row)
        scan_layout.addWidget(card)

        self.panel = ResultPanel(ctx, format_scan)
        charts = QWidget()
        charts_layout = QHBoxLayout(charts)
        self.services_chart = ImageLabel()
        self.hosts_chart = ImageLabel()
        charts_layout.addWidget(self.services_chart, 1)
        charts_layout.addWidget(self.hosts_chart, 1)
        self.panel.add_tab(charts, "Charts")
        scan_layout.addWidget(self.panel, 1)
        self.tabs.addTab(scan_tab, "Scan")

        # ---- Inventory tab
        inv_tab = QWidget()
        inv_layout = QVBoxLayout(inv_tab)
        inv_layout.setContentsMargins(0, 10, 0, 0)
        top = QHBoxLayout()
        top.addWidget(QLabel("Project"))
        self.inv_project = ProjectSelector(ctx, none_label="All projects", include_archived=True)
        self.inv_project.currentIndexChanged.connect(self.refresh_inventory)
        top.addWidget(self.inv_project)
        top.addStretch(1)
        refresh = secondary_button("Refresh")
        refresh.clicked.connect(self.refresh_inventory)
        top.addWidget(refresh)
        inv_layout.addLayout(top)
        inv_layout.addWidget(muted("Hosts and open ports merged from stored scans (latest data wins)."))
        self.inventory = DataTable(["Host", "Hostnames", "Open ports", "Services", "Last seen"],
                                   filter_placeholder="Filter inventory...")
        inv_layout.addWidget(self.inventory, 1)
        self.tabs.addTab(inv_tab, "Inventory")

        # ---- History tab
        hist_tab = QWidget()
        hist_layout = QVBoxLayout(hist_tab)
        hist_layout.setContentsMargins(0, 10, 0, 0)
        hist_layout.addWidget(muted("Double-click a scan to load its results."))
        self.history = DataTable(["Date", "Target", "Profile", "Status", "Summary"], filter_placeholder="Filter history...")
        self.history.rowActivated.connect(self._load_history)
        hist_layout.addWidget(self.history, 1)
        self.tabs.addTab(hist_tab, "History")

        self._profile_changed()

    # ----------------------------------------------------------------- state
    def on_show(self) -> None:
        try:
            self.nmap_status.setText(f"Nmap found: {find_nmap(self.ctx.settings.nmap_path)}")
            self.nmap_status.setStyleSheet("color: #34D399;")
            self.run_btn.setEnabled(True)
        except DependencyError as exc:
            self.nmap_status.setText(str(exc))
            self.nmap_status.setStyleSheet("color: #F87171;")
            self.run_btn.setEnabled(False)
        self.refresh_inventory()
        self.refresh_history()

    def _profile_changed(self) -> None:
        profile = PROFILES[self.profile.currentData()]
        self.profile_info.setText(profile.description)
        self.ports.setEnabled(profile.accepts_ports)
        if not profile.accepts_ports:
            self.ports.clear()

    def refresh_inventory(self) -> None:
        entries = self.ctx.projects.inventory(self.inv_project.project_id())
        rows = []
        for e in entries:
            services = sorted({p.get("service") or "unknown" for p in e["ports"]})
            rows.append([e["address"], ", ".join(e["hostnames"]), len(e["ports"]), ", ".join(services), e["last_seen"]])
        self.inventory.set_rows(rows, entries)

    def refresh_history(self) -> None:
        scans = self.ctx.projects.list_scans(module="scanner", limit=300)
        rows = [[s["started_at"], s["target"], s["profile"], s["status"], s["summary"]] for s in scans]
        self.history.set_rows(rows, [s["id"] for s in scans])

    def _load_history(self, scan_id: int) -> None:
        stored = self.ctx.projects.get_scan(scan_id)
        if not stored:
            return
        result = ModuleResult.from_dict(stored["result"])
        self.panel.set_result(result)
        self._draw_charts(result)
        self.tabs.setCurrentIndex(0)

    def _draw_charts(self, result: ModuleResult) -> None:
        services = result.data.get("services", {})
        per_host = {h["address"]: sum(1 for p in h["ports"] if p["state"] == "open")
                    for h in result.data.get("hosts", []) if h["status"] == "up"}
        self.services_chart.set_png(donut_png(services, "Services"))
        self.hosts_chart.set_png(bars_png(per_host, "Open ports per host"))

    # ------------------------------------------------------------------ scan
    def start(self) -> None:
        profile_key = self.profile.currentData()
        project_id = self.project.project_id()
        try:
            scope = self.scope_for(project_id)
            _, target = check_scan_target(self.target.text(), scope, self.consent.isChecked(),
                                          self.ctx.settings.max_scan_hosts)
            ports = None
            if PROFILES[profile_key].accepts_ports:
                ports = validate_port_spec(self.ports.text())
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
            return

        project_note = "" if project_id is None else "\nThe target is inside the selected project's scope."
        answer = QMessageBox.question(
            self, "Confirm authorized scan",
            f"Scan {target} using '{PROFILES[profile_key].label}'?\n\n"
            f"Only continue if you own this system or hold written permission to test it.{project_note}")
        if answer != QMessageBox.Yes:
            return

        settings = self.ctx.settings

        def work(progress):
            return run_scan(target, profile_key, settings, confirmed=True, scope=scope, ports=ports, progress=progress)

        def done(result: ModuleResult) -> None:
            self.panel.set_result(result)
            self._draw_charts(result)
            self.store_result(result, project_id)
            self.refresh_inventory()
            self.refresh_history()
            self.ctx.toast(result.summary, "success")

        self.run_task(work, done, [self.run_btn])
