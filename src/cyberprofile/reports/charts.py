"""Matplotlib charts rendered to PNG bytes (Agg backend, no display needed)."""

from __future__ import annotations

import functools
import io
import threading
from collections.abc import Mapping

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from cyberprofile.core.severity import SEVERITY_COLORS, SEVERITY_ORDER  # noqa: E402

BG = "#1A1526"
FG = "#E9E4F5"
GRID = "#3B3354"


_LOCK = threading.Lock()


def _locked(func):
    """pyplot is not thread-safe; serialise chart rendering across UI and worker threads."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        with _LOCK:
            return func(*args, **kwargs)

    return wrapper


def _themed(light: bool):
    bg, fg, grid = ("#FFFFFF", "#1F1B2E", "#D9D4E8") if light else (BG, FG, GRID)
    return bg, fg, grid


def _finish(fig) -> bytes:
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=150, facecolor=fig.get_facecolor(), bbox_inches="tight")
    plt.close(fig)
    return buffer.getvalue()


def _empty(fig, ax, text: str, fg: str) -> bytes:
    ax.axis("off")
    ax.text(0.5, 0.5, text, ha="center", va="center", color=fg, fontsize=11)
    return _finish(fig)


@_locked
def severity_bar_png(counts: Mapping[str, int], *, light: bool = False, size=(5.2, 2.8)) -> bytes:
    """Horizontal bar chart of findings per severity."""
    bg, fg, grid = _themed(light)
    fig, ax = plt.subplots(figsize=size, facecolor=bg)
    ax.set_facecolor(bg)
    if sum(counts.values()) == 0:
        return _empty(fig, ax, "No findings yet", fg)
    labels = [s.label for s in SEVERITY_ORDER]
    values = [counts.get(s.value, 0) for s in SEVERITY_ORDER]
    colors = [SEVERITY_COLORS[s] for s in SEVERITY_ORDER]
    bars = ax.barh(labels, values, color=colors, height=0.62)
    ax.bar_label(bars, padding=4, color=fg, fontsize=9)
    ax.tick_params(colors=fg, labelsize=9)
    ax.set_xlim(0, max(values) * 1.18 + 0.5)
    ax.xaxis.set_visible(False)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.grid(axis="x", color=grid, linewidth=0.5, alpha=0.5)
    return _finish(fig)


@_locked
def donut_png(data: Mapping[str, int], title: str = "", *, light: bool = False, size=(4.2, 3.0)) -> bytes:
    """Donut chart for a label -> count mapping (violet palette)."""
    bg, fg, _ = _themed(light)
    fig, ax = plt.subplots(figsize=size, facecolor=bg)
    items = [(k, v) for k, v in data.items() if v > 0]
    if not items:
        return _empty(fig, ax, "No data yet", fg)
    palette = ["#9333EA", "#A78BFA", "#C4B5FD", "#7C3AED", "#6D28D9", "#DDD6FE", "#4C1D95"]
    labels, values = zip(*items)
    ax.pie(values, labels=labels, colors=palette[: len(values)] * 2, startangle=90, counterclock=False,
           wedgeprops={"width": 0.42, "edgecolor": bg, "linewidth": 2},
           textprops={"color": fg, "fontsize": 9})
    if title:
        ax.set_title(title, color=fg, fontsize=10)
    return _finish(fig)


@_locked
def bars_png(data: Mapping[str, int], title: str = "", *, light: bool = False, size=(5.2, 2.8)) -> bytes:
    """Vertical bar chart (label -> count) in the violet accent colour."""
    bg, fg, grid = _themed(light)
    fig, ax = plt.subplots(figsize=size, facecolor=bg)
    ax.set_facecolor(bg)
    if not data or sum(data.values()) == 0:
        return _empty(fig, ax, "No data yet", fg)
    labels = list(data.keys())
    bars = ax.bar(labels, list(data.values()), color="#9333EA", width=0.6)
    ax.bar_label(bars, padding=3, color=fg, fontsize=9)
    ax.tick_params(colors=fg, labelsize=8)
    plt.setp(ax.get_xticklabels(), rotation=30, ha="right")
    ax.yaxis.set_visible(False)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.grid(axis="y", color=grid, linewidth=0.5, alpha=0.5)
    if title:
        ax.set_title(title, color=fg, fontsize=10)
    return _finish(fig)
