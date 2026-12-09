"""Reusable widgets: cards, tables, toast, result panel, dialog helpers."""

from __future__ import annotations

import html
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSortFilterProxyModel, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPixmap, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
                               QFormLayout, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QLineEdit,
                               QPlainTextEdit, QProgressBar, QPushButton, QSizePolicy, QSplitter, QTableView,
                               QTabWidget, QVBoxLayout, QWidget)

from cyberprofile.core.models import ModuleResult
from cyberprofile.core.severity import SEVERITY_COLORS, parse_severity
from cyberprofile.utils.errors import CyberProfileError
from cyberprofile.utils.export import FINDING_HEADERS, export_csv, export_json, findings_to_rows


# ------------------------------------------------------------------ basics
class Card(QFrame):
    """Rounded container with an optional title."""

    def __init__(self, title: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(10)
        if title:
            label = QLabel(title)
            label.setObjectName("CardTitle")
            self.body.addWidget(label)


class StatCard(Card):
    def __init__(self, label: str, parent: QWidget | None = None) -> None:
        super().__init__("", parent)
        self.value = QLabel("0")
        self.value.setObjectName("StatValue")
        caption = QLabel(label)
        caption.setObjectName("StatLabel")
        self.body.addWidget(self.value)
        self.body.addWidget(caption)

    def set_value(self, value: Any) -> None:
        self.value.setText(str(value))


def muted(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Muted")
    label.setWordWrap(True)
    return label


def warning_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Warning")
    label.setWordWrap(True)
    return label


def secondary_button(text: str) -> QPushButton:
    button = QPushButton(text)
    button.setObjectName("Secondary")
    button.setCursor(Qt.PointingHandCursor)
    return button


def danger_button(text: str) -> QPushButton:
    button = QPushButton(text)
    button.setObjectName("Danger")
    button.setCursor(Qt.PointingHandCursor)
    return button


def primary_button(text: str) -> QPushButton:
    button = QPushButton(text)
    button.setCursor(Qt.PointingHandCursor)
    return button


def fade_in(widget: QWidget, duration: int = 220) -> None:
    """Fade a widget in; the effect is removed afterwards to keep rendering fast."""
    effect = QGraphicsOpacityEffect(widget)
    widget.setGraphicsEffect(effect)
    animation = QPropertyAnimation(effect, b"opacity", widget)
    animation.setDuration(duration)
    animation.setStartValue(0.0)
    animation.setEndValue(1.0)
    animation.setEasingCurve(QEasingCurve.OutCubic)
    animation.finished.connect(lambda: widget.setGraphicsEffect(None))
    animation.start()
    widget._fade_animation = animation  # keep a reference alive


class BusyBar(QProgressBar):
    """Indeterminate loading indicator, hidden when idle."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setRange(0, 0)
        self.setTextVisible(False)
        self.setFixedHeight(4)
        self.hide()


class ImageLabel(QLabel):
    """Shows PNG bytes scaled to the available width."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._pixmap: QPixmap | None = None
        self.setAlignment(Qt.AlignCenter)
        self.setMinimumSize(1, 1)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)

    def set_png(self, data: bytes) -> None:
        pixmap = QPixmap()
        pixmap.loadFromData(data)
        self._pixmap = pixmap
        self._rescale()

    def _rescale(self) -> None:
        if self._pixmap is not None and not self._pixmap.isNull() and self.width() > 20:
            self.setPixmap(self._pixmap.scaledToWidth(self.width(), Qt.SmoothTransformation))

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(event)
        self._rescale()


class Toast(QLabel):
    """Non-blocking notification shown in the bottom-right corner."""

    COLORS = {"info": "#6D28D9", "success": "#047857", "error": "#B91C1C", "warning": "#B45309"}

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWordWrap(True)
        self.setTextInteractionFlags(Qt.NoTextInteraction)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)
        self.hide()

    def show_message(self, text: str, kind: str = "info", duration: int = 5000) -> None:
        color = self.COLORS.get(kind, self.COLORS["info"])
        self.setStyleSheet(f"background-color: {color}; color: white; border-radius: 10px; padding: 12px 18px; font-weight: 600;")
        self.setText(text)
        self.reposition()
        self.show()
        self.raise_()
        fade_in(self, 180)
        self._timer.start(duration if kind != "error" else max(duration, 8000))

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        width = max(240, min(460, parent.width() - 48))
        self.setFixedWidth(width)
        self.adjustSize()
        self.move(parent.width() - self.width() - 24, parent.height() - self.height() - 24)


# ------------------------------------------------------------------- table
class DataTable(QWidget):
    """Filterable, sortable table backed by a standard item model."""

    rowActivated = Signal(object)
    selectionChanged = Signal()
    SORT_ROLE = Qt.UserRole + 1

    def __init__(self, headers: Sequence[str], *, severity_column: int | None = None,
                 filter_placeholder: str = "Filter...", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.headers = list(headers)
        self.severity_column = severity_column
        self.model = QStandardItemModel(0, len(self.headers), self)
        self.model.setHorizontalHeaderLabels(self.headers)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setSortRole(self.SORT_ROLE)

        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(filter_placeholder)
        self.filter_edit.setClearButtonEnabled(True)
        self.filter_edit.textChanged.connect(self._on_filter)
        self.count_label = QLabel("")
        self.count_label.setObjectName("Muted")

        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.verticalHeader().setVisible(False)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.setWordWrap(False)
        self.view.setShowGrid(False)
        self.view.doubleClicked.connect(self._on_double_click)
        self.view.selectionModel().selectionChanged.connect(lambda *_: self.selectionChanged.emit())

        top = QHBoxLayout()
        top.addWidget(self.filter_edit, 1)
        top.addWidget(self.count_label)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(top)
        layout.addWidget(self.view, 1)

    def _sort_value(self, value: Any, column: int) -> Any:
        if self.severity_column is not None and column == self.severity_column:
            return parse_severity(value).rank
        if isinstance(value, (int, float)):
            return value
        return str(value).lower()

    def set_rows(self, rows: Sequence[Sequence[Any]], payloads: Sequence[Any] | None = None) -> None:
        self.view.setSortingEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        for index, row in enumerate(rows):
            items = []
            for column, value in enumerate(row):
                text = value.capitalize() if column == self.severity_column and isinstance(value, str) else str(value)
                item = QStandardItem(text)
                item.setData(self._sort_value(value, column), self.SORT_ROLE)
                if column == self.severity_column:
                    item.setForeground(QColor(SEVERITY_COLORS[parse_severity(value)]))
                items.append(item)
            if payloads is not None and items:
                items[0].setData(payloads[index], Qt.UserRole)
            self.model.appendRow(items)
        self.view.setSortingEnabled(True)
        self.view.resizeColumnsToContents()
        for column in range(len(self.headers) - 1):
            if self.view.columnWidth(column) > 360:
                self.view.setColumnWidth(column, 360)
        self._update_count()

    def _payload_at(self, proxy_index) -> Any:
        source = self.proxy.mapToSource(proxy_index)
        item = self.model.item(source.row(), 0)
        return item.data(Qt.UserRole) if item else None

    def selected_payloads(self) -> list[Any]:
        rows = self.view.selectionModel().selectedRows()
        return [p for p in (self._payload_at(i) for i in rows) if p is not None]

    def first_selected(self) -> Any | None:
        payloads = self.selected_payloads()
        return payloads[0] if payloads else None

    def visible_rows(self) -> list[list[str]]:
        rows = []
        for r in range(self.proxy.rowCount()):
            rows.append([self.proxy.index(r, c).data() or "" for c in range(len(self.headers))])
        return rows

    def rows(self) -> list[list[str]]:
        return self.visible_rows()

    def _on_filter(self, text: str) -> None:
        self.proxy.setFilterFixedString(text)
        self._update_count()

    def _on_double_click(self, index) -> None:
        payload = self._payload_at(index)
        if payload is not None:
            self.rowActivated.emit(payload)

    def _update_count(self) -> None:
        total, shown = self.model.rowCount(), self.proxy.rowCount()
        self.count_label.setText(f"{shown} of {total}" if shown != total else f"{total} rows")


# ----------------------------------------------------------------- selectors
class ProjectSelector(QComboBox):
    """Combo box listing projects; ``project_id()`` is None for 'No project'."""

    def __init__(self, ctx, none_label: str = "No project (history only)", include_archived: bool = False,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.none_label = none_label
        self.include_archived = include_archived
        self.setMinimumWidth(240)
        self.refresh()
        ctx.data_changed.connect(self.refresh)

    def refresh(self) -> None:
        current = self.project_id()
        self.blockSignals(True)
        self.clear()
        self.addItem(self.none_label, None)
        for project in self.ctx.projects.list_projects():
            if self.include_archived or project["status"] != "archived":
                self.addItem(project["name"], project["id"])
        index = self.findData(current)
        self.setCurrentIndex(max(index, 0))
        self.blockSignals(False)

    def project_id(self) -> int | None:
        return self.currentData()


def consent_checkbox(text: str) -> QCheckBox:
    box = QCheckBox(text)
    box.setChecked(False)
    return box


# ------------------------------------------------------------------ results
def default_summary(result: ModuleResult) -> str:
    lines = [result.summary, "", f"Target: {result.target}", f"Duration: {result.duration:.1f}s",
             f"Status: {result.status}"]
    if result.errors:
        lines += ["", "Warnings:"] + [f"  - {e}" for e in result.errors]
    return "\n".join(lines)


class ResultPanel(QWidget):
    """Summary, findings table with details, raw JSON and export buttons."""

    def __init__(self, ctx, formatter: Callable[[ModuleResult], str] = default_summary,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.formatter = formatter
        self.result: ModuleResult | None = None
        self.tabs = QTabWidget()

        self.summary = QPlainTextEdit()
        self.summary.setReadOnly(True)
        self.summary.setObjectName("Mono")
        self.tabs.addTab(self.summary, "Summary")

        self.table = DataTable(["Severity", "Title", "Target", "Module"], severity_column=0,
                               filter_placeholder="Filter findings...")
        self.table.selectionChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a finding to see details, evidence and remediation.")
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setSizes([260, 160])
        self.tabs.addTab(splitter, "Findings")

        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setObjectName("Mono")
        self.tabs.addTab(self.raw, "Raw data")

        export_json_btn = secondary_button("Export JSON")
        export_csv_btn = secondary_button("Export findings CSV")
        export_json_btn.clicked.connect(self._export_json)
        export_csv_btn.clicked.connect(self._export_csv)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(export_json_btn)
        buttons.addWidget(export_csv_btn)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tabs, 1)
        layout.addLayout(buttons)

    def add_tab(self, widget: QWidget, title: str) -> None:
        self.tabs.addTab(widget, title)

    def set_result(self, result: ModuleResult) -> None:
        self.result = result
        self.summary.setPlainText(self.formatter(result))
        findings = [f.to_dict() for f in result.findings]
        rows = [[f["severity"], f["title"], f["target"], f["module"]] for f in findings]
        self.table.set_rows(rows, findings)
        self.detail.clear()
        self.raw.setPlainText(json.dumps(result.to_dict(), indent=2, default=str))
        self.tabs.setCurrentIndex(0)

    def _show_detail(self) -> None:
        finding = self.table.first_selected()
        if not finding:
            return
        parts = [f"{finding['title']}", f"Severity: {finding['severity'].capitalize()}   Target: {finding['target']}", ""]
        if finding["description"]:
            parts += ["DESCRIPTION", finding["description"], ""]
        if finding["evidence"]:
            parts += ["EVIDENCE", finding["evidence"], ""]
        if finding["remediation"]:
            parts += ["REMEDIATION", finding["remediation"]]
        self.detail.setPlainText("\n".join(parts))

    def _default_dir(self) -> str:
        return self.ctx.settings.export_dir or str(Path.home())

    def _export_json(self) -> None:
        if not self.result:
            self.ctx.toast("Nothing to export yet.", "warning")
            return
        name = f"{self.result.module}-{_slug(self.result.target)}.json"
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", str(Path(self._default_dir()) / name), "JSON (*.json)")
        if path:
            self._safely(lambda: export_json(path, self.result.to_dict()), f"Exported to {path}")

    def _export_csv(self) -> None:
        if not self.result or not self.result.findings:
            self.ctx.toast("There are no findings to export.", "warning")
            return
        name = f"{self.result.module}-{_slug(self.result.target)}-findings.csv"
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", str(Path(self._default_dir()) / name), "CSV (*.csv)")
        if path:
            rows = findings_to_rows(f.to_dict() for f in self.result.findings)
            self._safely(lambda: export_csv(path, FINDING_HEADERS, rows), f"Exported to {path}")

    def _safely(self, action: Callable[[], Any], success: str) -> None:
        try:
            action()
        except CyberProfileError as exc:
            self.ctx.toast(str(exc), "error")
        else:
            self.ctx.toast(success, "success")


def _slug(text: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "_" for c in text)
    return cleaned[:60].strip("._") or "result"


def html_escape(text: str) -> str:
    return html.escape(text or "")


# ------------------------------------------------------------------- dialogs
def ask_form(parent: QWidget, title: str, fields: list[dict[str, Any]], ok_text: str = "Save") -> dict[str, Any] | None:
    """Show a modal form. Each field: ``{"key","label","kind": line|text|combo,"options","value"}``."""
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.setMinimumWidth(460)
    form = QFormLayout()
    form.setContentsMargins(4, 4, 4, 4)
    editors: dict[str, QWidget] = {}
    for spec in fields:
        kind = spec.get("kind", "line")
        if kind == "text":
            editor: QWidget = QPlainTextEdit()
            editor.setFixedHeight(110)
            editor.setPlainText(spec.get("value", ""))
        elif kind == "combo":
            editor = QComboBox()
            for label, data in spec.get("options", []):
                editor.addItem(label, data)
            index = editor.findData(spec.get("value"))
            editor.setCurrentIndex(max(index, 0))
        else:
            editor = QLineEdit(spec.get("value", ""))
            editor.setPlaceholderText(spec.get("placeholder", ""))
        editors[spec["key"]] = editor
        form.addRow(spec["label"], editor)
    buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
    buttons.button(QDialogButtonBox.Ok).setText(ok_text)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout = QVBoxLayout(dialog)
    layout.addLayout(form)
    layout.addWidget(buttons)
    if dialog.exec() != QDialog.Accepted:
        return None
    values: dict[str, Any] = {}
    for key, editor in editors.items():
        if isinstance(editor, QPlainTextEdit):
            values[key] = editor.toPlainText()
        elif isinstance(editor, QComboBox):
            values[key] = editor.currentData()
        else:
            values[key] = editor.text()
    return values
