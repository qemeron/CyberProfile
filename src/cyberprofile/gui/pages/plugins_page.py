from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, muted, primary_button
from cyberprofile.services.plugin_service import list_plugins

class PluginsPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Plugins", "Plugin architecture for extending CyberProfile. Plugins are discovered locally and not auto-executed unless trusted/enabled by code.", parent)
        card=Card("Installed plugins")
        self.table=DataTable(["Name","Version","Status","Path","Description"], filter_placeholder="Filter plugins...")
        card.body.addWidget(self.table)
        self.refresh_btn=primary_button("Refresh"); self.refresh_btn.clicked.connect(self.refresh); card.body.addWidget(self.refresh_btn)
        card.body.addWidget(muted("Drop trusted Python plugins in the plugins folder (see docs). Untrusted plugins are not auto-run."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
    def on_show(self): self.refresh()
    def refresh(self):
        rows=list_plugins()
        self.table.set_rows([[r['name'],r['version'],r['status'],r['path'],r['description']] for r in rows], rows)
        import json; self.out.setPlainText(json.dumps(rows, ensure_ascii=False, indent=2))
