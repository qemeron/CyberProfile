"""Local file hashing and metadata helpers (files are only read, never executed)."""

from __future__ import annotations

import hashlib
import mimetypes
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cyberprofile.utils.errors import StorageError, ValidationError

_ALGORITHMS = {"md5", "sha1", "sha256", "sha512"}


def hash_bytes(data: bytes, algorithm: str = "sha256") -> str:
    algorithm = algorithm.lower()
    if algorithm not in _ALGORITHMS:
        raise ValidationError(f"Unsupported hash algorithm: {algorithm}")
    return hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(chunk_size), b""):
                digest.update(chunk)
    except OSError as exc:
        raise StorageError(f"Cannot read {path}: {exc}") from exc
    return digest.hexdigest()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def file_metadata(path: str | Path) -> dict[str, Any]:
    p = Path(path).expanduser()
    try:
        st = p.stat()
    except OSError as exc:
        raise ValidationError(f"Cannot read file {p}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValidationError(f"Not a regular file: {p}")
    mime, _ = mimetypes.guess_type(p.name)
    return {"name": p.name, "path": str(p.resolve()), "extension": p.suffix.lower(), "size": st.st_size,
            "mime": mime or "application/octet-stream", "modified": _iso(st.st_mtime),
            "permissions": stat.filemode(st.st_mode)}
