# CyberProfile 2.0 — Advanced Intelligence & AI Edition

CyberProfile is a modular desktop cybersecurity toolkit for **authorized** security assessments. Version 2.0 expands the original project with OSINT platform intelligence, image metadata analysis, threat intelligence integrations, attack-surface snapshots, local analyzers, AI-assisted summaries, evidence vault, and audit comparison.

## Legal / ethical use
Use CyberProfile only on systems, domains, accounts, and data you own or have explicit written permission to assess.

The tool **does not**:
- bypass logins, CAPTCHA, MFA, or platform protections;
- access private mailboxes/messages;
- collect private personal data;
- identify people by face or track private individuals;
- perform active scanning outside user-initiated authorized actions.

OSINT username matches are **not proof of identity**.

## Main modules

### Core (existing, preserved)
- Dashboard
- Projects & scope
- Email Intelligence
- Network Scanner (Nmap, authorized scope)
- Web Security
- CVE Intelligence (NVD)
- Reports (PDF)
- Settings

### New in 2.0
- **OSINT 2.0**: platform tabs (All/Facebook/Instagram/TikTok/YouTube/X/Reddit/GitHub/Discord/Telegram/Twitch/Pinterest/LinkedIn/Snapchat/Other), username checks, cross-platform search, CSV/JSON export.
- **Image Intelligence**: EXIF/GPS metadata, optional OSM reverse geocode, optional OCR text-hint place lookup, Google Maps links, metadata-stripped copy.
- **Threat Intelligence**: VirusTotal / AbuseIPDB lookups (API keys required).
- **Attack Surface Monitor**: passive DNS/CT/TLS snapshot.
- **Network Mapper**: map from stored authorized scan inventory.
- **AI Assistant**: explain findings/remediation from selected context (opt-in).
- **Security Score**: 0-100 score from stored findings.
- **Log Analyzer**: local logs (`.txt/.log/.csv/.json`).
- **Phishing Analyzer**: local `.eml` heuristics.
- **Password Security**: local-only strength check.
- **File Analyzer**: hashes/type/metadata, optional VT hash reputation.
- **Evidence Vault**: evidence metadata/hash storage.
- **Compare Audits**: snapshot comparison.
- **Plugins**: local plugin metadata discovery.

## Installation (Linux Mint / Ubuntu)

```bash
cd CyberProfile
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
./run.sh
```

Or:

```bash
./install.sh
./run.sh
```

### Optional system dependencies
- `nmap` for Network Scanner: `sudo apt install nmap`
- `tesseract-ocr` for optional OCR text hints in Image Intelligence: `sudo apt install tesseract-ocr`
- `xvfb` only for headless screenshot/testing: `sudo apt install xvfb`

## API keys (Settings)
Configure in **Settings**:
- `NVD_API_KEY` / NVD field: CVE intelligence rate limits.
- `VT_API_KEY` / VirusTotal field: Threat Intelligence + file hash reputation.
- `ABUSEIPDB_API_KEY` / AbuseIPDB field: IP reputation.
- `CYBERPROFILE_AI_API_KEY` / AI key field: AI assistant (optional).

Environment variables override stored keys.

## OSINT notes
- Username checks use public profile URL patterns and HTTP status/markers.
- Some platforms may return inconclusive results due rate limits/login walls; this is expected.
- Discord has no reliable public profile-by-username URL; shown as unsupported/limited.
- Cross-platform name search returns public search links, not identity matches.

## Image Intelligence notes
- EXIF/GPS is read locally.
- Reverse geocoding and place hint lookups use public OSM Nominatim only when enabled by the user.
- No face recognition, no person identification, no private-address lookup.

## Data storage
Local data is stored in `~/.local/share/cyberprofile/` (or `CYBERPROFILE_HOME`):
- `cyberprofile.db` (SQLite)
- `settings.json`
- `logs/`

## Tests
```bash
PYTHONPATH=src pytest -q
```

## Screenshots
Real application screenshots are in [`screenshots/`](screenshots/).

## Build DEB (existing packaging)
See `packaging/build_deb.sh`.
