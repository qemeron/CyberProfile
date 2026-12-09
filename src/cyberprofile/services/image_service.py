"""Image Intelligence: local metadata + public landmark heuristics.

No face recognition / identity lookup. No automatic external upload.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.security import file_metadata, sha256_file

MODULE = "image_intel"


def _read_exif(path: Path) -> dict[str, Any]:
    try:
        from PIL import ExifTags, Image
    except Exception as exc:
        return {"_error": f"Pillow not available: {exc}"}
    try:
        img = Image.open(path)
        exif = img.getexif() or {}
        if not exif:
            return {}
        tags = {}
        for k, v in exif.items():
            name = ExifTags.TAGS.get(k, str(k))
            # Keep values JSON-safe/readable
            if isinstance(v, bytes):
                if len(v) > 64:
                    v = f"<bytes:{len(v)}>"
                else:
                    v = v.hex()
            tags[name] = v
        # GPS
        gps_info = {}
        gps_raw = exif.get_ifd(0x8825) if hasattr(exif, 'get_ifd') else None
        if gps_raw:
            gps_map = ExifTags.GPSTAGS
            for k, v in gps_raw.items():
                gps_info[gps_map.get(k, str(k))] = v
        if gps_info:
            tags["GPSInfo"] = gps_info
        return tags
    except Exception as exc:
        return {"_error": f"EXIF read failed: {exc.__class__.__name__}: {exc}"}


def _ratio_to_float(v) -> float:
    try:
        if isinstance(v, (tuple, list)) and len(v) == 2:
            return float(v[0]) / float(v[1])
        # PIL IFDRational behaves like float
        return float(v)
    except Exception:
        return 0.0


def _gps_to_decimal(gps: dict[str, Any]) -> tuple[float, float] | None:
    try:
        lat = gps.get("GPSLatitude")
        lat_ref = gps.get("GPSLatitudeRef", "N")
        lon = gps.get("GPSLongitude")
        lon_ref = gps.get("GPSLongitudeRef", "E")
        if not lat or not lon:
            return None
        lat_d = _ratio_to_float(lat[0]) + _ratio_to_float(lat[1]) / 60 + _ratio_to_float(lat[2]) / 3600
        lon_d = _ratio_to_float(lon[0]) + _ratio_to_float(lon[1]) / 60 + _ratio_to_float(lon[2]) / 3600
        if str(lat_ref).upper().startswith("S"):
            lat_d = -lat_d
        if str(lon_ref).upper().startswith("W"):
            lon_d = -lon_d
        if not (-90 <= lat_d <= 90 and -180 <= lon_d <= 180):
            return None
        return (lat_d, lon_d)
    except Exception:
        return None


def _extract_text_hints(path: Path) -> list[str]:
    # Optional OCR via pytesseract if available; no hard dependency.
    hints = []
    try:
        import pytesseract  # type: ignore
        from PIL import Image
        img = Image.open(path)
        text = pytesseract.image_to_string(img)
        for line in text.splitlines():
            line = line.strip()
            if len(line) >= 4 and len(line) <= 80 and re.search(r"[A-Za-z]{3}", line):
                hints.append(line)
    except Exception:
        pass
    # also use filename tokens as weak hints
    stem = path.stem
    for token in re.split(r"[_\-\s]+", stem):
        if len(token) >= 4 and re.search(r"[A-Za-z]{3}", token):
            hints.append(token)
    # dedupe preserve order
    seen=set(); out=[]
    for h in hints:
        k=h.lower()
        if k not in seen:
            seen.add(k); out.append(h)
    return out[:20]


def _reverse_geocode(lat: float, lon: float, *, user_agent: str, timeout: int, contact_email: str = "") -> dict[str, Any] | None:
    # Public Nominatim endpoint. Requires valid User-Agent; optional email.
    import requests
    params = {"format": "jsonv2", "lat": str(lat), "lon": str(lon)}
    if contact_email:
        params["email"] = contact_email
    headers = {"User-Agent": user_agent}
    try:
        resp = requests.get("https://nominatim.openstreetmap.org/reverse", params=params, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}
        data = resp.json()
        return data
    except Exception as exc:
        return {"error": exc.__class__.__name__}


def _search_place(query: str, *, user_agent: str, timeout: int, contact_email: str = "", limit: int = 5) -> list[dict[str, Any]]:
    import requests
    params = {"format": "jsonv2", "q": query, "limit": str(limit)}
    if contact_email:
        params["email"] = contact_email
    headers = {"User-Agent": user_agent}
    try:
        resp = requests.get("https://nominatim.openstreetmap.org/search", params=params, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            return [{"query": query, "error": f"HTTP {resp.status_code}"}]
        out = []
        for item in resp.json()[:limit]:
            out.append({
                "query": query,
                "name": item.get("display_name"),
                "lat": item.get("lat"),
                "lon": item.get("lon"),
                "type": item.get("type"),
                "class": item.get("class"),
                "importance": item.get("importance"),
                "source": "OpenStreetMap Nominatim (public)",
            })
        return out
    except Exception as exc:
        return [{"query": query, "error": exc.__class__.__name__}]


def remove_metadata_copy(src: Path, dst: Path) -> Path:
    try:
        from PIL import Image
    except Exception as exc:
        raise ValidationError(f"Pillow is required to remove metadata: {exc}")
    img = Image.open(src)
    data = list(img.getdata())
    clean = Image.new(img.mode, img.size)
    clean.putdata(data)
    # do not copy info/exif
    clean.save(dst)
    return dst


def analyze_image(path_str: str, settings, *, do_reverse_geocode: bool = False, do_landmark_hints: bool = False,
                  progress: ProgressCallback | None = None) -> ModuleResult:
    path = Path(path_str).expanduser()
    if not path.exists() or not path.is_file():
        raise ValidationError(f"Image file not found: {path}")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=str(path), profile="image")
    notify(progress, "Reading file metadata...")
    meta = file_metadata(path)
    try:
        meta["sha256"] = sha256_file(path)
    except Exception as exc:
        result.errors.append(str(exc))
    result.data["file"] = meta

    notify(progress, "Reading EXIF metadata...")
    exif = _read_exif(path)
    result.data["exif"] = exif
    gps = exif.get("GPSInfo") if isinstance(exif, dict) else None
    coords = _gps_to_decimal(gps) if isinstance(gps, dict) else None
    result.data["gps"] = {"present": bool(coords), "coordinates": coords}

    locations: list[dict[str, Any]] = []
    if coords:
        lat, lon = coords
        locations.append({
            "name": f"GPS coordinates from EXIF ({lat:.6f}, {lon:.6f})",
            "city": "",
            "country": "",
            "confidence": "high",
            "basis": "Image EXIF GPS coordinates",
            "lat": lat,
            "lon": lon,
            "map_url": f"https://www.google.com/maps/search/?api=1&query={lat},{lon}",
            "source": "EXIF",
        })
        if do_reverse_geocode:
            notify(progress, "Reverse geocoding EXIF GPS via public OpenStreetMap Nominatim...")
            rg = _reverse_geocode(lat, lon, user_agent=settings.effective_user_agent(), timeout=settings.http_timeout,
                                  contact_email=getattr(settings, "osint_contact_email", ""))
            result.data["reverse_geocode"] = rg
            if isinstance(rg, dict) and rg.get("display_name"):
                locations.insert(0, {
                    "name": rg.get("name") or rg.get("display_name"),
                    "city": (rg.get("address") or {}).get("city") or (rg.get("address") or {}).get("town") or (rg.get("address") or {}).get("village") or "",
                    "country": (rg.get("address") or {}).get("country") or "",
                    "confidence": "high",
                    "basis": "EXIF GPS + public reverse geocoding",
                    "lat": lat,
                    "lon": lon,
                    "map_url": f"https://www.google.com/maps/search/?api=1&query={lat},{lon}",
                    "source": "OpenStreetMap Nominatim",
                })
        else:
            result.data["reverse_geocode"] = {"skipped": "User did not request external reverse geocoding."}

    hints = []
    if do_landmark_hints:
        notify(progress, "Extracting visible text hints (local OCR if available)...")
        hints = _extract_text_hints(path)
        result.data["text_hints"] = hints
        if hints:
            # query top hints; may be noisy, so mark low confidence
            for hint in hints[:3]:
                notify(progress, f"Searching public place name candidate: {hint}")
                for place in _search_place(hint, user_agent=settings.effective_user_agent(), timeout=settings.http_timeout,
                                          contact_email=getattr(settings, "osint_contact_email", ""), limit=3):
                    if place.get("error") or not place.get("lat"):
                        continue
                    locations.append({
                        "name": place.get("name"),
                        "city": "",
                        "country": "",
                        "confidence": "low",
                        "basis": f"Text/filename hint '{hint}' matched public place name; requires manual verification",
                        "lat": float(place["lat"]),
                        "lon": float(place["lon"]),
                        "map_url": f"https://www.google.com/maps/search/?api=1&query={place['lat']},{place['lon']}",
                        "source": place.get("source"),
                    })
        else:
            result.data.setdefault("notes", []).append("No OCR/text hints available. Install optional 'pytesseract' + Tesseract for text hint extraction.")
    else:
        result.data["text_hints"] = []
        result.data["landmark_hints_skipped"] = "User did not request landmark/text hint lookup."

    # Deduplicate by map_url/name
    seen = set(); dedup=[]
    for loc in locations:
        k = (loc.get("map_url"), loc.get("name"))
        if k in seen: continue
        seen.add(k); dedup.append(loc)
    result.data["locations"] = dedup

    # Findings
    if coords:
        result.findings.append(Finding(
            MODULE, path.name, "Image contains GPS coordinates in EXIF", Severity.MEDIUM,
            "Embedded GPS coordinates can reveal where a photo was taken.",
            f"{coords[0]:.6f}, {coords[1]:.6f}",
            "Remove metadata before sharing images publicly when location privacy matters.",
        ))
    elif isinstance(exif, dict) and exif and not exif.get("_error"):
        result.findings.append(Finding(
            MODULE, path.name, "Image metadata (EXIF) present", Severity.INFO,
            "Metadata may include device/time information. No GPS coordinates were detected.",
            ", ".join(list(exif.keys())[:12]),
            "Review metadata before sharing; remove if unnecessary.",
        ))
    else:
        result.findings.append(Finding(
            MODULE, path.name, "No EXIF metadata detected or metadata unavailable", Severity.INFO,
            "The file may have no EXIF metadata or the format may not contain it.",
            str(exif.get("_error")) if isinstance(exif, dict) else "",
            "No action required.",
        ))

    if do_landmark_hints:
        result.findings.append(Finding(
            MODULE, path.name, "Landmark hints are heuristic only", Severity.INFO,
            "Any place suggestions from text/filename hints are low-confidence and must be manually verified. The tool does not identify people or private addresses.",
            "\n".join(hints[:10]) or "(no hints)",
            "Verify with independent public sources before using in a report.",
        ))

    result.summary = f"Image analyzed: EXIF keys={len(exif) if isinstance(exif, dict) else 0}, GPS={'yes' if coords else 'no'}, candidate locations={len(dedup)}."
    result.duration = watch.elapsed
    return result
