from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted, primary_button, secondary_button
from cyberprofile.services.phishing_service import analyze_eml
from cyberprofile.utils.export import export_json

class PhishingPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Phishing Analyzer", "Analyze local .eml files for header/link/attachment indicators. No mailbox login, no sending.", parent)
        card=Card("EML file")
        row=QHBoxLayout(); self.path=QLineEdit(); pick=secondary_button("Choose .eml"); pick.clicked.connect(self.pick)
        self.run_btn=primary_button("Analyze"); self.run_btn.clicked.connect(self.run)
        self.export_btn=secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        row.addWidget(self.path,1); row.addWidget(pick); row.addWidget(self.run_btn); row.addWidget(self.export_btn)
        card.body.addLayout(row); card.body.addWidget(muted("Local file analysis only. Heuristics do not guarantee detection."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
        self._last=None
    def pick(self):
        p,_=QFileDialog.getOpenFileName(self,"Choose EML",str(Path.home()),"Email (*.eml)")
        if p: self.path.setText(p)
    def run(self):
        p=self.path.text().strip()
        if not p: self.ctx.toast("Choose an .eml file.","warning"); return
        def work(progress): return analyze_eml(p, progress=progress)
        def done(r): self._last=r; import json; self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2)); self.store_result(r,None); self.ctx.toast(r.summary,"success")
        self.run_task(work, done, [self.run_btn])
    def export(self):
        if not self._last: self.ctx.toast("No result.","warning"); return
        path,_=QFileDialog.getSaveFileName(self,"Export JSON",str(Path.home()/"phishing-analysis.json"),"JSON (*.json)")
        if path: export_json(path,self._last.to_dict()); self.ctx.toast(f"Exported to {path}","success")
