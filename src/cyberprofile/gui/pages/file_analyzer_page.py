from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QCheckBox, QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted, primary_button, secondary_button
from cyberprofile.services.file_service import analyze_file
from cyberprofile.utils.export import export_json

class FileAnalyzerPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "File Analyzer", "Compute hashes and inspect local file metadata. Optional VirusTotal hash reputation check. File is never executed.", parent)
        card=Card("File")
        form=QFormLayout(); self.path=QLineEdit(); pick=secondary_button("Choose file"); pick.clicked.connect(self.pick)
        row=QHBoxLayout(); row.addWidget(self.path,1); row.addWidget(pick); form.addRow("Path", row)
        self.chk_rep=QCheckBox("Check hash reputation in VirusTotal (requires API key)"); form.addRow("", self.chk_rep)
        card.body.addLayout(form)
        actions=QHBoxLayout(); self.run_btn=primary_button("Analyze file"); self.run_btn.clicked.connect(self.run)
        self.export_btn=secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        actions.addWidget(self.run_btn); actions.addWidget(self.export_btn); actions.addStretch(1); card.body.addLayout(actions)
        card.body.addWidget(muted("Local analysis only. The file is not executed."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
        self._last=None
    def pick(self):
        p,_=QFileDialog.getOpenFileName(self, "Choose file", str(Path.home()))
        if p: self.path.setText(p)
    def run(self):
        p=self.path.text().strip()
        if not p: self.ctx.toast("Choose a file.", "warning"); return
        def work(progress): return analyze_file(p, self.ctx.settings, check_reputation=self.chk_rep.isChecked(), progress=progress)
        def done(r): self._last=r; import json; self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2)); self.store_result(r,None); self.ctx.toast(r.summary,"success")
        self.run_task(work, done, [self.run_btn])
    def export(self):
        if not self._last: self.ctx.toast("No result.", "warning"); return
        path,_=QFileDialog.getSaveFileName(self,"Export JSON",str(Path.home()/"file-analysis.json"),"JSON (*.json)")
        if path: export_json(path,self._last.to_dict()); self.ctx.toast(f"Exported to {path}","success")
