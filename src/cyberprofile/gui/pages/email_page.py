"""Email intelligence page."""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLineEdit

from cyberprofile.core.models import ModuleResult
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, ProjectSelector, ResultPanel, consent_checkbox, muted, primary_button
from cyberprofile.services.email_service import run_email_analysis
from cyberprofile.utils.errors import AuthorizationError, CyberProfileError
from cyberprofile.utils.validators import validate_dkim_selector, validate_email


def format_email(result: ModuleResult) -> str:
    assessment = result.data.get("assessment", {})
    lines = [result.summary, ""]
    mx = result.data.get("mx", {}).get("records", [])
    lines.append("MX records: " + (", ".join(f"{p} {h}" for p, h in mx) if mx else "none"))
    spf = result.data.get("spf", {}).get("records", [])
    lines.append("SPF: " + (spf[0] if spf else "not published"))
    if "dns_lookups" in result.data.get("spf", {}):
        lines.append(f"SPF DNS lookups: {result.data['spf']['dns_lookups']} / 10")
    dmarc = result.data.get("dmarc", {}).get("records", [])
    lines.append("DMARC: " + (dmarc[0] if dmarc else "not published"))
    dkim = result.data.get("dkim", {})
    lines.append("DKIM: " + (dkim.get("note") or f"selector '{dkim.get('selector')}' -> {len(dkim.get('records', []))} record(s)"))
    if assessment:
        lines += ["", f"Grade: {assessment['grade']}  Score: {assessment['score']}/100",
                  "Open the Findings tab for an explanation of each result."]
    if result.errors:
        lines += ["", "Warnings:"] + [f"  - {e}" for e in result.errors]
    return "\n".join(lines)


class EmailPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Email Intelligence", "Check email syntax and a domain's MX, SPF, DMARC and DKIM "
                         "configuration. Only DNS is queried; mailboxes are never contacted.", parent)
        card = Card("Address")
        form = QFormLayout()
        self.address = QLineEdit()
        self.address.setPlaceholderText("user@example.com")
        self.address.returnPressed.connect(self.start)
        self.selector = QLineEdit()
        self.selector.setPlaceholderText("optional, e.g. google or selector1")
        self.project = ProjectSelector(ctx)
        form.addRow("Email address", self.address)
        form.addRow("DKIM selector", self.selector)
        form.addRow("Project", self.project)
        card.body.addLayout(form)
        self.consent = consent_checkbox("I am authorized to assess this domain (or it is my own).")
        card.body.addWidget(self.consent)
        row = QHBoxLayout()
        self.run_btn = primary_button("Analyze")
        self.run_btn.clicked.connect(self.start)
        row.addWidget(self.run_btn)
        row.addWidget(muted("No mailbox enumeration, no password recovery, no account access."), 1)
        card.body.addLayout(row)
        self.root.addWidget(card)
        self.panel = ResultPanel(ctx, format_email)
        self.root.addWidget(self.panel, 1)

    def start(self) -> None:
        try:
            _, domain = validate_email(self.address.text())
            selector = self.selector.text().strip()
            if selector:
                validate_dkim_selector(selector)
            if not self.consent.isChecked():
                raise AuthorizationError("Confirm that you are authorized to assess this domain.")
            project_id = self.project.project_id()
            self.ensure_in_scope(domain, project_id)
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
            return
        settings, address = self.ctx.settings, self.address.text()

        def work(progress):
            return run_email_analysis(address, settings, dkim_selector=selector or None, progress=progress)

        def done(result: ModuleResult) -> None:
            self.panel.set_result(result)
            self.store_result(result, project_id)
            self.ctx.toast("Email analysis complete - saved to history.", "success")

        self.run_task(work, done, [self.run_btn])
