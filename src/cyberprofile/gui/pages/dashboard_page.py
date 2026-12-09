"""Dashboard with statistics, charts and recent activity."""

from __future__ import annotations

from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QWidget

from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ImageLabel, StatCard, primary_button, secondary_button
from cyberprofile.reports.charts import donut_png, severity_bar_png


class DashboardPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Dashboard", "Overview of your assessments, findings and recent activity.", parent)
        ctx.data_changed.connect(self.refresh)

        cards = QHBoxLayout()
        self.stat_projects = StatCard("Projects")
        self.stat_active = StatCard("Active projects")
        self.stat_scans = StatCard("Module runs")
        self.stat_findings = StatCard("Open findings")
        self.stat_critical = StatCard("Critical + high")
        for card in (self.stat_projects, self.stat_active, self.stat_scans, self.stat_findings, self.stat_critical):
            cards.addWidget(card)
        self.root.addLayout(cards)

        grid_host = QWidget()
        grid = QGridLayout(grid_host)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(12)
        sev_card = Card("Open findings by severity")
        self.sev_chart = ImageLabel()
        sev_card.body.addWidget(self.sev_chart)
        mod_card = Card("Activity by module")
        self.mod_chart = ImageLabel()
        mod_card.body.addWidget(self.mod_chart)
        recent_card = Card("Recent activity")
        self.recent = DataTable(["Date", "Module", "Target", "Result"], filter_placeholder="Filter activity...")
        recent_card.body.addWidget(self.recent)
        grid.addWidget(sev_card, 0, 0)
        grid.addWidget(mod_card, 0, 1)
        grid.addWidget(recent_card, 1, 0, 1, 2)
        grid.setRowStretch(1, 1)
        self.root.addWidget(grid_host, 1)

        actions = QHBoxLayout()
        new_project = primary_button("New project")
        new_project.clicked.connect(lambda: ctx.navigate("projects"))
        for label, key in (("OSINT", "osint"), ("Email", "email"), ("Scanner", "scanner"), ("Web", "web"), ("CVE", "cve")):
            button = secondary_button(f"Open {label}")
            button.clicked.connect(lambda _=False, k=key: ctx.navigate(k))
            actions.addWidget(button)
        actions.addStretch(1)
        actions.addWidget(new_project)
        self.root.addLayout(actions)

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        stats = self.ctx.projects.stats()
        self.stat_projects.set_value(stats["projects"])
        self.stat_active.set_value(stats["active_projects"])
        self.stat_scans.set_value(stats["scans"])
        self.stat_findings.set_value(stats["findings"])
        self.stat_critical.set_value(stats["critical_high"])
        self.sev_chart.set_png(severity_bar_png(stats["severity_counts"]))
        self.mod_chart.set_png(donut_png(stats["scans_by_module"]))
        scans = self.ctx.projects.list_scans(limit=25)
        self.recent.set_rows([[s["started_at"], s["module"], s["target"], s["summary"]] for s in scans])
