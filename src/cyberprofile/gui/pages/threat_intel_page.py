from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted, primary_button, secondary_button
from cyberprofile.services.threat_intel_service import run_threat_intel
from cyberprofile.utils.export import export_json
from PySide6.QtWidgets import QFileDialog

class ThreatIntelPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Threat Intelligence", "Check IP/domain/hash reputation using configured public sources (VirusTotal, AbuseIPDB). API keys required.", parent)
        card = Card("Indicator")
        form = QFormLayout()
        self.indicator = QLineEdit(); self.indicator.setPlaceholderText("IP, domain, or file hash (SHA256/SHA1/MD5)")
        form.addRow("Indicator", self.indicator); card.body.addLayout(form)
        row = QHBoxLayout(); self.run_btn = primary_button("Check reputation"); self.run_btn.clicked.connect(self.run)
        self.export_btn = secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        row.addWidget(self.run_btn); row.addWidget(self.export_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("No automatic blocking. Results are reputation signals and may be false positives/negatives."))
        self.root.addWidget(card)
        self.out = QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
        self._last=None
    def run(self):
        indicator = self.indicator.text().strip()
        if not indicator: self.ctx.toast("Enter an indicator.", "warning"); return
        def work(progress): return run_threat_intel(indicator, self.ctx.settings, progress=progress)
        def done(r):
            self._last=r; import json; self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2)); self.store_result(r,None); self.ctx.toast(r.summary, "success")
        self.run_task(work, done, [self.run_btn])
    def export(self):
        if not self._last: self.ctx.toast("No result.", "warning"); return
        path,_=QFileDialog.getSaveFileName(self, "Export JSON", str(Path.home()/"threat-intel.json"), "JSON (*.json)")
        if path: export_json(path, self._last.to_dict()); self.ctx.toast(f"Exported to {path}", "success")
