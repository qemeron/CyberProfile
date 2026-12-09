from __future__ import annotations
from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLineEdit, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, muted, primary_button
from cyberprofile.services.password_service import assess_password

class PasswordPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Password Security", "Local password strength assessment. Password is never stored, logged, or sent to APIs.", parent)
        card=Card("Password check")
        form=QFormLayout(); self.pw=QLineEdit(); self.pw.setEchoMode(QLineEdit.Password); self.pw.setPlaceholderText("Enter password to evaluate locally")
        form.addRow("Password", self.pw); card.body.addLayout(form)
        row=QHBoxLayout(); self.run_btn=primary_button("Assess locally"); self.run_btn.clicked.connect(self.run); row.addWidget(self.run_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("Local only. No network calls. No storage."))
        self.root.addWidget(card)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
    def run(self):
        pw=self.pw.text()
        if not pw: self.ctx.toast("Enter a password.", "warning"); return
        try:
            r=assess_password(pw)
            import json
            self.out.setPlainText(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
            self.ctx.toast(r.summary, "success")
        except Exception as exc:
            self.ctx.toast(str(exc), "error")
        finally:
            self.pw.clear()
