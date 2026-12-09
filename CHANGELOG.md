# Changelog

## 2.0.0 - 2026-05-13 (Advanced Intelligence & AI Edition)

### Added
- **OSINT 2.0 tabbed module** with platform tabs: All Platforms, Facebook, Instagram, TikTok, YouTube, X/Twitter, Reddit, GitHub, Discord (public-only limitation), Telegram, Twitch, Pinterest, LinkedIn, Snapchat, Other Platforms.
- **Username Intelligence**: public profile URL checks, status (found/not found/inconclusive/unsupported), copy/open URL, export CSV.
- **Cross-Platform Search**: username checks across platforms; name queries return public search links (no identity confirmation). Export JSON.
- **Image Intelligence**: drag/drop image, EXIF metadata table, GPS extraction, optional reverse geocode (OSM Nominatim), optional local OCR text hints + public place lookup, Google Maps link generation, metadata-stripped copy export, JSON report export.
- **Threat Intelligence**: IP/domain/hash reputation lookups via VirusTotal and AbuseIPDB (API keys required), risk scoring, history in scan records.
- **Attack Surface Monitor**: passive domain snapshot (DNS, CT subdomains, TLS certificate metadata), export JSON, history.
- **Network Mapper**: inventory/map view built from stored authorized Nmap scan results, export JSON.
- **AI Assistant**: configurable provider (OpenAI-compatible/Ollama/none), explicit opt-in before sending selected context, summarizes findings/score and suggests remediation.
- **Security Score**: 0-100 overall/category score from stored open findings; shows priorities and "no data != secure".
- **Log Analyzer**: local log analysis for errors/auth failures/suspicious IP patterns, export JSON.
- **Phishing Analyzer**: local `.eml` header/link/attachment heuristics (SPF/DKIM/DMARC header signals), export JSON.
- **Password Security**: local-only password strength/entropy/pattern assessment; never stored/sent.
- **File Analyzer**: SHA256/SHA1/MD5, type/signature, size/metadata, optional VirusTotal hash reputation.
- **Evidence Vault**: store evidence metadata/notes/file hashes linked to projects; export selected evidence JSON.
- **Compare Audits**: create project snapshots and compare current findings/score vs snapshot.
- **Plugin System**: local plugin discovery/metadata registry (`plugins/` directory), no auto-execution of untrusted plugins.
- **Settings 2.0**: VirusTotal/AbuseIPDB/AI provider settings, OSINT contact email, AI data-sharing opt-in.
- **DB models**: EvidenceItem and AuditSnapshot tables.
- **Tests**: added basic tests for password hashing/plugin registry.

### Changed
- Version bumped to 2.0.0.
- Navigation expanded with new modules.
- OSINT service refactored into platform registry + username/cross-platform services.
- README/README_OPENCODE updated for 2.0 architecture and continuation prompt.

### Safety/Legal
- No login/CAPTCHA bypass.
- No private mailbox access.
- No identity/face recognition.
- No active scanning outside explicit user action and scope checks.
- API keys required for selected external intelligence providers.
