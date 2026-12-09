from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QPixmap
from PySide6.QtWidgets import (QCheckBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
                               QPushButton, QVBoxLayout, QWidget)

from cyberprofile.gui.pages.base import BasePage
from cyberprofile.gui.widgets import Card, DataTable, muted, primary_button, secondary_button
from cyberprofile.services.image_service import analyze_image, remove_metadata_copy
from cyberprofile.utils.errors import CyberProfileError
from cyberprofile.utils.export import export_json


class DropLabel(QLabel):
    def __init__(self, on_path, parent=None):
        super().__init__("Drop image here or click 'Choose image'", parent)
        self.on_path = on_path
        self.setAcceptDrops(True)
        self.setAlignment(Qt.AlignCenter)
        self.setMinimumHeight(180)
        self.setStyleSheet("border: 2px dashed #6D28D9; border-radius: 12px; padding: 18px; color: #C4B5FD;")
    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls(): e.acceptProposedAction()
    def dropEvent(self, e):
        for u in e.mimeData().urls():
            p = u.toLocalFile()
            if p:
                self.on_path(p)
                break


class ImageIntelPage(BasePage):
    def __init__(self, ctx, parent=None):
        super().__init__(ctx, "Image Intelligence", "Analyze image metadata (EXIF/GPS) locally. Optional public landmark hint lookup uses OSM Nominatim. No face recognition, no identity lookup.", parent)
        top = Card("Image")
        self.path = QLineEdit(); self.path.setPlaceholderText("Select an image file...")
        pick = secondary_button("Choose image"); pick.clicked.connect(self.pick)
        self.drop = DropLabel(self.set_path)
        row = QHBoxLayout(); row.addWidget(self.path,1); row.addWidget(pick)
        top.body.addLayout(row); top.body.addWidget(self.drop)
        opts = QHBoxLayout()
        self.chk_reverse = QCheckBox("Reverse geocode GPS (OSM Nominatim, public API)")
        self.chk_landmarks = QCheckBox("Landmark/text hints (local OCR if available + OSM search)")
        opts.addWidget(self.chk_reverse); opts.addWidget(self.chk_landmarks); opts.addStretch(1)
        top.body.addLayout(opts)
        top.body.addWidget(muted("No upload happens automatically. External lookups occur only if enabled. No person identification/private address tracking."))
        actions = QHBoxLayout()
        self.run_btn = primary_button("Analyze image"); self.run_btn.clicked.connect(self.run)
        self.clean_btn = secondary_button("Remove metadata (save copy)"); self.clean_btn.clicked.connect(self.remove_meta)
        self.export_btn = secondary_button("Export JSON"); self.export_btn.clicked.connect(self.export)
        for b in (self.run_btn,self.clean_btn,self.export_btn): actions.addWidget(b)
        actions.addStretch(1); top.body.addLayout(actions)
        self.root.addWidget(top)

        self.preview = QLabel("No image loaded"); self.preview.setAlignment(Qt.AlignCenter); self.preview.setMinimumHeight(220)
        self.preview.setStyleSheet("background:#120d1f; border-radius:10px;")
        self.meta_table = DataTable(["Field","Value"], filter_placeholder="Filter metadata...")
        self.loc_table = DataTable(["Name","City/Country","Confidence","Basis","Map URL"], filter_placeholder="Filter locations...")
        self.loc_table.view.doubleClicked.connect(self.open_map)
        self.raw = QPlainTextEdit(); self.raw.setReadOnly(True); self.raw.setPlaceholderText("Analysis details...")
        self.root.addWidget(self.preview)
        self.root.addWidget(muted("Metadata"))
        self.root.addWidget(self.meta_table, 1)
        row2 = QHBoxLayout(); self.open_map_btn = secondary_button("Open selected map"); self.open_map_btn.clicked.connect(self.open_map)
        row2.addWidget(muted("Candidate locations / GPS")); row2.addStretch(1); row2.addWidget(self.open_map_btn)
        self.root.addLayout(row2)
        self.root.addWidget(self.loc_table, 1)
        self._last = None

    def pick(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose image", str(Path.home()), "Images (*.jpg *.jpeg *.png *.webp *.tif *.tiff *.bmp)")
        if path: self.set_path(path)
    def set_path(self, p):
        self.path.setText(p)
        pix = QPixmap(p)
        if not pix.isNull():
            self.preview.setPixmap(pix.scaled(self.preview.size()*0.98, Qt.KeepAspectRatio, Qt.SmoothTransformation))

    def run(self):
        p = self.path.text().strip()
        if not p: self.ctx.toast("Select an image first.", "warning"); return
        def work(progress):
            return analyze_image(p, self.ctx.settings, do_reverse_geocode=self.chk_reverse.isChecked(), do_landmark_hints=self.chk_landmarks.isChecked(), progress=progress)
        def done(result):
            self._last = result
            rows = []
            for k,v in (result.data.get('file') or {}).items(): rows.append([f"file.{k}", str(v)])
            exif = result.data.get('exif') or {}
            for k,v in list(exif.items())[:200]:
                rows.append([f"exif.{k}", str(v)[:300]])
            self.meta_table.set_rows(rows, rows)
            locs = result.data.get('locations') or []
            self.loc_table.set_rows([[l.get('name',''), f"{l.get('city','')} {l.get('country','')}".strip(), l.get('confidence',''), l.get('basis',''), l.get('map_url','')] for l in locs], locs)
            import json
            self.raw.setPlainText(json.dumps(result.to_dict(), ensure_ascii=False, indent=2)[:200000])
            self.store_result(result, None)
            self.ctx.toast(result.summary, "success")
        self.run_task(work, done, [self.run_btn])

    def open_map(self):
        row = self.loc_table.first_selected()
        if not row or not row.get('map_url'):
            self.ctx.toast("Select a location with a map URL.", "warning"); return
        QDesktopServices.openUrl(QUrl(row['map_url']))

    def remove_meta(self):
        p = self.path.text().strip()
        if not p: self.ctx.toast("Select an image first.", "warning"); return
        dst, _ = QFileDialog.getSaveFileName(self, "Save cleaned copy", str(Path(p).with_name(Path(p).stem + ".cleaned" + Path(p).suffix)))
        if not dst: return
        try:
            remove_metadata_copy(Path(p), Path(dst))
            self.ctx.toast(f"Saved metadata-stripped copy: {dst}", "success")
        except Exception as exc:
            self.ctx.toast(str(exc), "error")

    def export(self):
        if not self._last: self.ctx.toast("No result to export.", "warning"); return
        path,_ = QFileDialog.getSaveFileName(self, "Export JSON", str(Path.home()/"image-intel.json"), "JSON (*.json)")
        if not path: return
        export_json(path, self._last.to_dict()); self.ctx.toast(f"Exported to {path}", "success")
