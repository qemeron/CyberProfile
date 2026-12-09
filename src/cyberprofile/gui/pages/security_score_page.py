from __future__ import annotations
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, muted, primary_button
from cyberprofile.services.security_score_service import compute_security_score

class SecurityScorePage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Security Score", "Aggregated 0-100 score based on stored open findings. No data does not mean secure.", parent)
        card=Card("Scope")
        row=QHBoxLayout(); self.project=ProjectSelector(ctx, none_label="All projects", include_archived=True)
        self.run_btn=primary_button("Calculate score"); self.run_btn.clicked.connect(self.run)
        row.addWidget(self.project); row.addWidget(self.run_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("Scores are based on available findings only."))
        self.root.addWidget(card)
        self.table=DataTable(["Category","Score","Open findings","Top issues"], filter_placeholder="Filter categories...")
        self.root.addWidget(self.table,1)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
        self._last=None
    def run(self):
        def work(_progress): return compute_security_score(self.ctx.projects, self.project.project_id())
        def done(r):
            self._last=r
            cats = r.data.get("categories", {})
            rows=[]
            for name,v in cats.items():
                rows.append([name, v.get("score"), v.get("count"), " | ".join(v.get("top_issues",[])[:2])])
            self.table.set_rows(rows, rows)
            import json; self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
            self.ctx.toast(r.summary, "success")
        self.run_task(work, done, [self.run_btn])
