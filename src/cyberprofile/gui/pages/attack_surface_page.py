from __future__ import annotations
from pathlib import Path
from PySide6.QtWidgets import QFileDialog, QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, ProjectSelector, consent_checkbox, muted, primary_button, secondary_button
from cyberprofile.services.attack_surface_service import run_attack_surface
from cyberprofile.utils.errors import AuthorizationError, CyberProfileError
from cyberprofile.utils.export import export_json
from cyberprofile.utils.validators import validate_domain

class AttackSurfacePage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Attack Surface Monitor", "Passive inventory of public domain surface: DNS, CT subdomains, TLS certificate info. Only authorized scope should be monitored.", parent)
        card=Card("Domain")
        form=QFormLayout(); self.domain=QLineEdit(); self.domain.setPlaceholderText("example.com")
        self.project=ProjectSelector(ctx)
        form.addRow("Domain", self.domain); form.addRow("Project", self.project); card.body.addLayout(form)
        self.consent=consent_checkbox("I am authorized to assess this domain (or it is my own)."); card.body.addWidget(self.consent)
        row=QHBoxLayout(); self.run_btn=primary_button("Collect surface snapshot"); self.run_btn.clicked.connect(self.run)
        self.export_btn=secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        row.addWidget(self.run_btn); row.addWidget(self.export_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("Passive only. No intrusive scanning. Use Network Scanner for authorized active scans."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
        self._last=None
    def run(self):
        try:
            domain=validate_domain(self.domain.text())
            if not self.consent.isChecked(): raise AuthorizationError("Confirm authorization for this domain.")
            project_id=self.project.project_id(); self.ensure_in_scope(domain, project_id)
        except CyberProfileError as exc: self.ctx.toast(str(exc), "error"); return
        def work(progress): return run_attack_surface(domain, self.ctx.settings, progress=progress)
        def done(r):
            self._last=r; import json; self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
            self.store_result(r, project_id); self.ctx.toast(r.summary, "success")
        self.run_task(work, done, [self.run_btn])
    def export(self):
        if not self._last: self.ctx.toast("No result.", "warning"); return
        path,_=QFileDialog.getSaveFileName(self,"Export JSON",str(Path.home()/"attack-surface.json"),"JSON (*.json)")
        if path: export_json(path,self._last.to_dict()); self.ctx.toast(f"Exported to {path}", "success")
