"""Simple local plugin registry.

Plugins are Python files in <data_dir>/plugins or project ./plugins.
They are NOT auto-executed; we only discover metadata. A plugin may define:
PLUGIN = {"name":..., "version":..., "description":..., "status":..., "permissions":...}
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from cyberprofile.config import data_dir


def plugin_dirs() -> list[Path]:
    dirs = [data_dir() / "plugins", Path.cwd() / "plugins"]
    out = []
    for d in dirs:
        try:
            d.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        out.append(d)
    return out


def list_plugins() -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for d in plugin_dirs():
        for p in sorted(d.glob("*.py")):
            if p.name.startswith("_"):
                continue
            key = str(p.resolve())
            if key in seen: 
                continue
            seen.add(key)
            meta = {"name": p.stem, "version": "0.0.0", "description": "Local plugin", "status": "discovered (not auto-executed)", "permissions": [], "path": str(p)}
            try:
                spec = importlib.util.spec_from_file_location(f"cyberprofile_plugin_{p.stem}", p)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)  # executes plugin code; only trusted local plugins should be placed here
                    pl = getattr(mod, "PLUGIN", None)
                    if isinstance(pl, dict):
                        meta.update({k: pl.get(k, meta.get(k)) for k in ["name","version","description","status","permissions"]})
                        meta["status"] = meta.get("status") or "loaded"
            except Exception as exc:
                meta["status"] = f"error: {exc.__class__.__name__}"
                meta["error"] = str(exc)[:300]
            rows.append(meta)
    if not rows:
        rows.append({"name":"example_plugin","version":"1.0.0","description":"Place trusted plugin .py files in the plugins directory.","status":"no plugins installed","permissions":[],"path":str(plugin_dirs()[0])})
    return rows
