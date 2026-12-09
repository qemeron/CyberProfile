from __future__ import annotations
import json
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit
from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, ProjectSelector, muted, primary_button
from cyberprofile.services.security_score_service import compute_security_score

class CompareAuditsPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Compare Audits", "Create snapshots and compare current state against a previous snapshot for a project.", parent)
        card=Card("Snapshots")
        row=QHBoxLayout(); self.project=ProjectSelector(ctx); self.create_btn=primary_button("Create snapshot now"); self.create_btn.clicked.connect(self.create_snapshot)
        self.compare_btn=primary_button("Compare selected vs current"); self.compare_btn.clicked.connect(self.compare)
        row.addWidget(self.project); row.addWidget(self.create_btn); row.addWidget(self.compare_btn); row.addStretch(1); card.body.addLayout(row)
        card.body.addWidget(muted("Snapshots store summary of findings, scans and score for the selected project."))
        self.root.addWidget(card)
        self.table=DataTable(["Date","Project","Name","Score","Summary"], filter_placeholder="Filter snapshots...")
        self.root.addWidget(self.table,1)
        self.out=QPlainTextEdit(); self.out.setReadOnly(True); self.root.addWidget(self.out,1)
    def on_show(self): self.refresh()
    def refresh(self):
        rows=self.ctx.projects.list_audit_snapshots(project_id=self.project.project_id())
        self.table.set_rows([[r['created_at'], r['project_id'], r['name'], r['score'], r['summary']] for r in rows], rows)
    def _snapshot_payload(self, project_id):
        findings=self.ctx.projects.list_findings(project_id=project_id, limit=5000)
        scans=self.ctx.projects.list_scans(project_id=project_id, limit=1000)
        score=compute_security_score(self.ctx.projects, project_id).to_dict()
        return {"findings": findings, "scans": scans, "score": score}
    def create_snapshot(self):
        project_id=self.project.project_id()
        if project_id is None: self.ctx.toast("Select a project.", "warning"); return
        payload=self._snapshot_payload(project_id)
        score=payload['score']['data']['overall']
        name=f"Snapshot project {project_id}"
        summary=f"findings={len(payload['findings'])} scans={len(payload['scans'])} score={score}"
        self.ctx.projects.add_audit_snapshot(project_id=project_id, name=name, summary=summary, score=int(score), snapshot=payload)
        self.ctx.toast("Snapshot created.", "success"); self.refresh()
    def compare(self):
        sel=self.table.first_selected()
        if not sel: self.ctx.toast("Select a snapshot.","warning"); return
        project_id=self.project.project_id() or sel.get('project_id')
        current=self._snapshot_payload(project_id)
        old=sel.get('snapshot',{})
        old_find={(f.get('module'),f.get('target'),f.get('title'),f.get('severity')) for f in old.get('findings',[])}
        cur_find={(f.get('module'),f.get('target'),f.get('title'),f.get('severity')) for f in current.get('findings',[])}
        new_issues = sorted(list(cur_find - old_find))
        fixed = sorted(list(old_find - cur_find))
        out={
            'snapshot': {'id': sel['id'], 'date': sel['created_at'], 'score': sel.get('score')},
            'current_score': current['score']['data']['overall'],
            'new_issues_count': len(new_issues),
            'fixed_issues_count': len(fixed),
            'new_issues': new_issues[:100],
            'fixed_issues': fixed[:100],
            'scan_count_before': len(old.get('scans',[])),
            'scan_count_now': len(current.get('scans',[])),
        }
        self.out.setPlainText(json.dumps(out, ensure_ascii=False, indent=2))
        self.ctx.toast("Comparison ready.", "success")
