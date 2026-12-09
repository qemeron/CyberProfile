from __future__ import annotations
import json
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, ProjectSelector, muted, primary_button
from cyberprofile.services.ai_service import ask_ai
from cyberprofile.services.security_score_service import compute_security_score

class AiAssistantPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "AI Assistant", "Explain findings and suggest remediations using configured AI provider. Only uses provided context; can be disabled.", parent)
        card=Card("Question")
        row=QHBoxLayout(); self.project=ProjectSelector(ctx, none_label="All projects", include_archived=True)
        row.addWidget(self.project); row.addStretch(1); card.body.addLayout(row)
        self.include_findings=QCheckBox("Include open findings summary"); self.include_findings.setChecked(True)
        self.include_score=QCheckBox("Include security score"); self.include_score.setChecked(True)
        card.body.addWidget(self.include_findings); card.body.addWidget(self.include_score)
        self.prompt=QPlainTextEdit(); self.prompt.setPlaceholderText("Ask about scan results, risks, remediation priorities, or explain a term...")
        self.prompt.setMaximumHeight(120)
        card.body.addWidget(self.prompt)
        act=QHBoxLayout(); self.run_btn=primary_button("Ask AI"); self.run_btn.clicked.connect(self.run); act.addWidget(self.run_btn); act.addStretch(1); card.body.addLayout(act)
        card.body.addWidget(muted("Requires AI settings and explicit consent toggle in Settings. Never sends passwords."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
    def run(self):
        question=self.prompt.toPlainText().strip()
        if not question: self.ctx.toast("Enter a question.","warning"); return
        project_id=self.project.project_id()
        def work(_):
            context={"project_id":project_id}
            if self.include_findings.isChecked():
                context["open_findings"] = self.ctx.projects.list_findings(project_id=project_id, status="open", limit=100)
            if self.include_score.isChecked():
                context["security_score"] = compute_security_score(self.ctx.projects, project_id).to_dict()
            return ask_ai(self.ctx.settings, question, context)
        def done(r):
            self.out.setPlainText(r.data.get("answer") or json.dumps(r.data, ensure_ascii=False, indent=2))
            self.ctx.toast("AI response ready.", "success")
        self.run_task(work, done, [self.run_btn])
