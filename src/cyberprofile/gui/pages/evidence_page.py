from __future__ import annotations
import json
from pathlib import Path
from PySide6.QtWidgets import QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, muted, primary_button, secondary_button
from cyberprofile.utils.security import file_metadata, sha256_file
from cyberprofile.utils.export import export_json

class EvidencePage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Evidence Vault", "Store evidence metadata, notes and file hashes linked to projects. Files are not copied unless you export.", parent)
        card=Card("Add evidence")
        form=QFormLayout(); self.project=ProjectSelector(ctx); self.title=QLineEdit(); self.kind=QLineEdit("note"); self.source=QLineEdit(); self.desc=QPlainTextEdit(); self.desc.setMaximumHeight(90)
        form.addRow("Project", self.project); form.addRow("Title", self.title); form.addRow("Kind", self.kind); form.addRow("Source/path", self.source); form.addRow("Description", self.desc)
        card.body.addLayout(form)
        row=QHBoxLayout(); pick=secondary_button("Pick file"); pick.clicked.connect(self.pick)
        add=primary_button("Add evidence"); add.clicked.connect(self.add)
        export_btn=secondary_button("Export selected JSON"); export_btn.clicked.connect(self.export_selected)
        row.addWidget(pick); row.addWidget(add); row.addWidget(export_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("For files, SHA256 is calculated locally and stored with metadata."))
        self.root.addWidget(card)
        self.table=DataTable(["Date","Project","Kind","Title","SHA256","Source"], filter_placeholder="Filter evidence...")
        self.root.addWidget(self.table,1)
        self.refresh_btn=secondary_button("Refresh"); self.refresh_btn.clicked.connect(self.refresh); self.root.addWidget(self.refresh_btn)
        self._rows=[]
    def on_show(self): self.refresh()
    def pick(self):
        p,_=QFileDialog.getOpenFileName(self,"Choose file",str(Path.home()))
        if p:
            self.source.setText(p)
            if not self.title.text().strip(): self.title.setText(Path(p).name)
            if self.kind.text().strip() in ('','note'): self.kind.setText('file')
    def add(self):
        title=self.title.text().strip() or 'Evidence'
        source=self.source.text().strip()
        meta={}; sha=''
        if source and Path(source).exists() and Path(source).is_file():
            try:
                meta=file_metadata(source); sha=sha256_file(source)
            except Exception as e: self.ctx.toast(str(e), "error"); return
        eid=self.ctx.projects.add_evidence(project_id=self.project.project_id(), kind=self.kind.text().strip() or 'note', title=title, description=self.desc.toPlainText(), source=source, sha256=sha, metadata=meta)
        self.ctx.notify_changed(); self.refresh(); self.ctx.toast(f"Evidence saved (id {eid}).", "success")
    def refresh(self):
        rows=self.ctx.projects.list_evidence(project_id=None, limit=500)
        self._rows=rows
        self.table.set_rows([[r.get('collected_at'), r.get('project_id'), r.get('kind'), r.get('title'), (r.get('sha256') or '')[:16], r.get('source')] for r in rows], rows)
    def export_selected(self):
        row=self.table.first_selected()
        if not row: self.ctx.toast("Select evidence row.","warning"); return
        path,_=QFileDialog.getSaveFileName(self,"Export evidence JSON",str(Path.home()/f"evidence-{row['id']}.json"),"JSON (*.json)")
        if path: export_json(path,row); self.ctx.toast(f"Exported to {path}","success")
