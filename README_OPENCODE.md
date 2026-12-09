# CyberProfile 2.0 — OpenCode Continuation Guide

## Purpose
This file helps OpenCode (or another coding agent) continue development safely.

## Architecture

```text
src/cyberprofile/
  config.py                 # settings/datadir
  core/                     # models, severity, authorization
  db/                       # SQLAlchemy models + session
  security/                 # low-level checks (dns/tls/web/nmap/email/whois/subdomains)
    osint_platforms/        # public platform URL rules and username checks
  services/                 # orchestration/business logic returning ModuleResult
  gui/
    app.py                  # bootstrap
    context.py              # shared settings/db/services/signals
    main_window.py          # sidebar navigation
    pages/                  # one page per module
    widgets.py              # reusable UI components
  reports/                  # charts + PDF
  utils/                    # validators/export/security/logging/errors
```

## Key 2.0 services
- `services/osint_service.py` — domain OSINT + username search + cross-platform.
- `security/osint_platforms/registry.py` — platform specs and safe public checks.
- `services/image_service.py` — EXIF/GPS, optional OSM reverse geocode/hints, metadata strip.
- `services/threat_intel_service.py` — VirusTotal/AbuseIPDB.
- `services/attack_surface_service.py` — passive DNS/CT/TLS snapshot.
- `services/security_score_service.py` — score aggregation.
- `services/log_service.py`, `phishing_service.py`, `password_service.py`, `file_service.py`.
- `services/ai_service.py` — provider calls with explicit opt-in.
- `services/plugin_service.py` — local plugin discovery.

## Data model
`db/models.py` includes:
- existing: Client/Project/ScopeTarget/Note/ScanRecord/FindingRecord/ReportRecord
- new: EvidenceItem, AuditSnapshot

## Safety rules (must keep)
- No login/CAPTCHA bypass.
- No private mailbox scraping.
- No face recognition / identity claims.
- No active scanning without explicit authorization and scope checks.
- Do not store passwords or send them to APIs.
- External API calls only when configured and user-initiated; AI only with opt-in.

## How to add a new module
1. Add service in `services/` returning `ModuleResult`.
2. Add GUI page in `gui/pages/`.
3. Register page import + `NAV` entry in `gui/main_window.py`.
4. Add tests in `tests/`.
5. Update README/CHANGELOG.

## Suggested next prompt for OpenCode

```text
Continue CyberProfile 2.0 in /path/to/CyberProfile.
Read README_OPENCODE.md, gui/main_window.py, services/osint_service.py, security/osint_platforms/registry.py, and db/models.py first.
Implement the next improvement without breaking existing modules.
Priorities:
1. Add real unit tests for image_service (EXIF/GPS parsing), threat_intel_service (mocked HTTP), phishing_service (.eml fixtures), and log_service.
2. Improve OSINT platform checks with per-platform adapters and better inconclusive handling (still no login/CAPTCHA bypass).
3. Add export/report integration for Image Intelligence and Evidence Vault into PDF reports.
4. Add network graph visualization (QGraphicsScene) in Network Mapper using stored scan inventory.
5. Add plugin permission model and safe plugin loading (no auto-exec of untrusted code).
Run tests, then update CHANGELOG and README.
```

## Known limitations
- Some social platforms block anonymous/public automated checks; results may be inconclusive.
- Discord username profile lookup is not reliably public.
- Image landmark detection is heuristic (OCR hints + public place search), not visual landmark AI.
- Threat intel requires API keys.
- AI assistant requires provider config and explicit opt-in.
- GUI tests/screenshots require PySide6 runtime (offscreen in headless env).
