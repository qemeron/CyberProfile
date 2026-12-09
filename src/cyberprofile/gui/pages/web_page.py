"""Web security page."""

from __future__ import annotations

from PySide6.QtWidgets import QFormLayout, QHBoxLayout, QLineEdit

from cyberprofile.core.models import ModuleResult
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, ProjectSelector, ResultPanel, consent_checkbox, muted, primary_button
from cyberprofile.services.web_service import run_web_assessment
from cyberprofile.utils.errors import AuthorizationError, CyberProfileError
from cyberprofile.utils.validators import validate_url


def format_web(result: ModuleResult) -> str:
    lines = [result.summary, ""]
    http = result.data.get("http", {})
    if http:
        lines.append(f"HTTP status: {http.get('status')}")
        lines.append("Request chain:")
        for hop in http.get("chain", []):
            note = f"  ({hop['note']})" if hop.get("note") else ""
            lines.append(f"  {hop['status']}  {hop['url']}{note}")
        cookies = http.get("cookies", [])
        lines.append(f"Cookies set: {len(cookies)}")
    tls = result.data.get("tls")
    if tls:
        cert = tls.get("certificate", {})
        lines += ["", "TLS:", f"  Protocol: {tls.get('protocol')}  Cipher: {tls.get('cipher')}",
                  f"  Certificate verified: {tls.get('verified')}"]
        if cert.get("subject"):
            lines += [f"  Subject: {cert['subject'].get('commonName', '')}",
                      f"  Issuer: {cert['issuer'].get('organizationName', cert['issuer'].get('commonName', ''))}",
                      f"  Valid until: {cert.get('not_after')}"]
        elif tls.get("verify_error"):
            lines.append(f"  Verification error: {tls['verify_error']}")
        legacy = result.data.get("tls_legacy_protocols", {})
        for name, accepted in legacy.items():
            lines.append(f"  {name}: " + {True: "ACCEPTED", False: "rejected", None: "not testable here"}[accepted])
    if result.errors:
        lines += ["", "Warnings:"] + [f"  - {e}" for e in result.errors]
    return "\n".join(lines)


class WebPage(BasePage):
    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, "Web Security", "Non-destructive HTTP/HTTPS inspection: status, redirects, security "
                         "headers, cookie attributes and TLS configuration.", parent)
        card = Card("Target")
        form = QFormLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://example.com")
        self.url.returnPressed.connect(self.start)
        self.project = ProjectSelector(ctx)
        form.addRow("URL", self.url)
        form.addRow("Project", self.project)
        card.body.addLayout(form)
        self.consent = consent_checkbox("I am authorized to test this website (active requests will be sent).")
        card.body.addWidget(self.consent)
        row = QHBoxLayout()
        self.run_btn = primary_button("Inspect")
        self.run_btn.clicked.connect(self.start)
        row.addWidget(self.run_btn)
        row.addWidget(muted("Only GET and OPTIONS requests; redirects to other hosts are never followed."), 1)
        card.body.addLayout(row)
        self.root.addWidget(card)
        self.panel = ResultPanel(ctx, format_web)
        self.root.addWidget(self.panel, 1)

    def start(self) -> None:
        try:
            url = validate_url(self.url.text())
            if not self.consent.isChecked():
                raise AuthorizationError("Confirm that you are authorized to test this website.")
            project_id = self.project.project_id()
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
            return
        settings = self.ctx.settings
        scope = self.scope_for(project_id)

        def work(progress):
            return run_web_assessment(url, settings, confirmed=True, scope=scope, progress=progress)

        def done(result: ModuleResult) -> None:
            self.panel.set_result(result)
            self.store_result(result, project_id)
            self.ctx.toast("Web inspection complete - saved to history.", "success")

        self.run_task(work, done, [self.run_btn])
