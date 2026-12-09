from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLabel, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, muted, primary_button, secondary_button
from cyberprofile.utils.export import export_json

class NetworkMapPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Network Mapper", "Visualize discovered hosts/services from stored authorized scan results. No scanning is performed here.", parent)
        card=Card("Project inventory")
        row=QHBoxLayout(); self.project=ProjectSelector(ctx, none_label="All projects", include_archived=True)
        self.refresh_btn=primary_button("Load inventory"); self.refresh_btn.clicked.connect(self.refresh)
        self.export_btn=secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        row.addWidget(self.project); row.addWidget(self.refresh_btn); row.addWidget(self.export_btn); row.addStretch(1)
        card.body.addLayout(row); card.body.addWidget(muted("Data comes from saved Network Scanner results. Run authorized scans in Network Scanner first."))
        self.root.addWidget(card)
        self.table=DataTable(["Host","Hostnames","Open ports","Services","Last seen"], filter_placeholder="Filter hosts...")
        self.root.addWidget(self.table,1)
        self.map=QPlainTextEdit(); self.map.setReadOnly(True); self.map.setPlaceholderText("Text network map..."); self.root.addWidget(self.map,1)
        self._data=[]
    def refresh(self):
        self._data = self.ctx.projects.inventory(self.project.project_id())
        rows=[]
        lines=["Network map (from stored scan inventory)"]
        for e in self._data:
            services=sorted({p.get('service') or 'unknown' for p in e.get('ports',[])})
            ports=", ".join(f"{p.get('port')}/{p.get('protocol')}" for p in e.get('ports',[]))
            rows.append([e.get('address'), ", ".join(e.get('hostnames',[])), ports, ", ".join(services), e.get('last_seen','')])
            lines.append(f"- {e.get('address')} ({', '.join(e.get('hostnames',[])) or 'no hostname'})")
            for p in e.get('ports',[]):
                lines.append(f"    - {p.get('port')}/{p.get('protocol')} {p.get('service','')} {p.get('product','')} {p.get('version','')}")
        self.table.set_rows(rows, self._data)
        self.map.setPlainText("\n".join(lines) if self._data else "No inventory data. Run authorized scans first.")
        self.ctx.toast(f"Loaded {len(self._data)} hosts from inventory.", "success")
    def export(self):
        if not self._data: self.ctx.toast("No inventory loaded.","warning"); return
        path,_=QFileDialog.getSaveFileName(self,"Export JSON",str(Path.home()/"network-map.json"),"JSON (*.json)")
        if path: export_json(path, {"hosts": self._data}); self.ctx.toast(f"Exported to {path}", "success")
