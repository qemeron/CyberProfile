"""Application settings and data/asset locations."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import tempfile
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from cyberprofile.utils.errors import StorageError

APP_NAME = "cyberprofile"
MAX_TEXT = 200
MAX_SECRET = 500


def default_user_agent() -> str:
    from cyberprofile import __version__

    return f"CyberProfile/{__version__} (authorized security assessment)"


def data_dir() -> Path:
    """Per-user data folder (``$CYBERPROFILE_DATA_DIR`` or ``$XDG_DATA_HOME/cyberprofile``), created with mode 0700."""
    override = os.environ.get("CYBERPROFILE_DATA_DIR", "").strip()
    if override:
        path = Path(override).expanduser()
    else:
        base = os.environ.get("XDG_DATA_HOME", "").strip() or str(Path.home() / ".local" / "share")
        path = Path(base).expanduser() / APP_NAME
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise StorageError(f"Cannot create data folder {path}: {exc}") from exc
    return path


def assets_dir() -> Path:
    """Folder with icons; works from a source checkout and from a PyInstaller bundle."""
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return Path(bundle) / "assets"
    return Path(__file__).resolve().parents[2] / "assets"


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _clamp_float(value: Any, default: float, low: float, high: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return max(low, min(high, number))


def _text(value: Any, max_len: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable()).strip()[:max_len]


_INT_LIMITS = {"http_timeout": (2, 120), "nmap_timeout": (30, 7200), "max_scan_hosts": (1, 1024)}
_FLOAT_LIMITS = {"dns_timeout": (1.0, 60.0)}
_SECRETS = {"nvd_api_key", "virustotal_api_key", "abuseipdb_api_key", "ai_api_key"}
_AI_PROVIDERS = {"none", "openai_compatible", "ollama"}


@dataclass
class Settings:
    http_timeout: int = 15
    dns_timeout: float = 5.0
    user_agent: str = ""
    nvd_api_key: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    osint_contact_email: str = ""
    ai_provider: str = "none"
    ai_base_url: str = ""
    ai_model: str = ""
    ai_api_key: str = ""
    ai_allow_data: bool = False
    nmap_path: str = ""
    nmap_timeout: int = 600
    max_scan_hosts: int = 256
    export_dir: str = ""
    terms_accepted: bool = False
    first_run_done: bool = False

    def __post_init__(self) -> None:
        self.normalise()

    def normalise(self) -> Settings:
        """Clamp numbers, trim text and coerce types in place (also used on loaded files)."""
        defaults = {f.name: f.default for f in fields(self)}
        for name, (low, high) in _INT_LIMITS.items():
            setattr(self, name, _clamp_int(getattr(self, name), defaults[name], low, high))
        for name, (low, high) in _FLOAT_LIMITS.items():
            setattr(self, name, _clamp_float(getattr(self, name), defaults[name], low, high))
        for f in fields(self):
            value = getattr(self, f.name)
            if f.type in ("str", str):
                setattr(self, f.name, _text(value, MAX_SECRET if f.name in _SECRETS else MAX_TEXT))
            elif f.type in ("bool", bool):
                setattr(self, f.name, bool(value) if isinstance(value, (bool, int)) else defaults[f.name])
        if self.ai_provider not in _AI_PROVIDERS:
            self.ai_provider = "none"
        return self

    # Environment variables win over stored keys.
    def _env_or(self, env: str, stored: str) -> str:
        return os.environ.get(env, "").strip() or stored

    def effective_nvd_key(self) -> str:
        return self._env_or("NVD_API_KEY", self.nvd_api_key)

    def effective_vt_key(self) -> str:
        return self._env_or("VT_API_KEY", self.virustotal_api_key)

    def effective_abuseipdb_key(self) -> str:
        return self._env_or("ABUSEIPDB_API_KEY", self.abuseipdb_api_key)

    def effective_ai_key(self) -> str:
        return self._env_or("CYBERPROFILE_AI_API_KEY", self.ai_api_key)

    def effective_user_agent(self) -> str:
        return self.user_agent or default_user_agent()

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> Settings:
        if not isinstance(raw, dict):
            return cls()
        known = {f.name for f in fields(cls)}
        settings = cls.__new__(cls)
        for f in fields(cls):
            setattr(settings, f.name, f.default)
        for key, value in raw.items():
            if key in known:
                setattr(settings, key, value)
        return settings.normalise()


class SettingsStore:
    """Loads/saves :class:`Settings` as JSON with owner-only permissions."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else data_dir() / "settings.json"

    def load(self) -> Settings:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return Settings()
        except (OSError, ValueError, UnicodeDecodeError):
            return Settings()
        return Settings.from_dict(raw)

    def save(self, settings: Settings) -> None:
        settings.normalise()
        payload = json.dumps(settings.to_dict(), indent=2, sort_keys=True)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd, tmp = tempfile.mkstemp(prefix=".settings-", dir=self.path.parent)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                os.replace(tmp, self.path)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
            os.chmod(self.path, 0o600)
        except OSError as exc:
            raise StorageError(f"Cannot save settings to {self.path}: {exc}") from exc
