# Feature implementation matrix (v4)

Honest status per capability. "Unconfigured" means the real adapter is
implemented but needs operator credentials; it never fabricates results.

| Capability | Status | Notes |
| --- | --- | --- |
| URL / message / screenshot-text analysis | Implemented | Deterministic agents + optional dual-LLM consensus |
| Email (.eml) + SPF/DKIM/DMARC parsing | Implemented | Attachment metadata only, never executed |
| QR / quishing, phone-number checks | Implemented | Web, CLI, API |
| Deep-scan sandbox page inspection | Implemented | SSRF-safe, no JS, no form submission |
| Domain intel (DNS/TLS/RDAP) | Implemented | Opt-in network checks |
| Local threat-feed import (txt/CSV/URLhaus format) | Implemented | Operator-supplied file |
| Case history, HTML/STIX/CSV export | Implemented | SQLite, redacted before write |
| Analyst feedback + precision/recall summary | Implemented | Labelled cases only, counts shown |
| API-key auth with roles (viewer/analyst/admin) | Implemented | Optional; open when `PHISHGUARD_API_KEYS` unset |
| Rate limiting, security headers | Implemented | In-memory token bucket per key/IP |
| Hash-chained audit log | Implemented | JSONL, redacted summaries, verifiable chain |
| URLhaus / PhishTank / Safe Browsing / VirusTotal | Unconfigured by default | Real adapters; set provider env keys to enable |
| Threat graph / campaign correlation | Partial | Endpoints consumed by dashboard when present |
| SOC dashboard (stats, cases, integrations) | Implemented | Bilingual Arabic RTL / English |
| Browser extension, installable PWA web edition | Implemented | Offline heuristic fallback |
| Multi-tenancy, SSO/MFA, RBAC beyond API keys | Not yet | Single-operator deployment model |
| Telegram / WhatsApp official integrations | Not yet | Requires platform business accounts |
| Voice-phishing transcription | Not yet | Transcript text can be analysed as a message |
| MISP / OpenCTI / TAXII sync | Not yet | STIX 2.1 export exists; no live sync |
| PostgreSQL / Redis / Kafka / Kubernetes | Not yet | SQLite + single process; scale path documented |
| ClamAV / YARA attachment scanning | Not yet | Metadata-only attachment analysis today |
| Automated response (block/quarantine integrations) | Not yet | Recommended action only; human executes |

## v5.0 additions (2026-12-23)

| Item | Status | Evidence |
|---|---|---|
| Threat intelligence layer (ingest/dedupe/expiry/history/health) | COMPLETE | tests/test_v5_ti.py 10/10 |
| STIX 2.1 bundle + import | COMPLETE | test_v5_ti.py |
| TAXII 2.1 client | PARTIAL | client implemented; not live-tested (needs server credentials) |
| SIEM/SOAR adapters (webhook HMAC, Splunk HEC, Elastic, CEF) | COMPLETE | dry-run tested; live delivery needs endpoints/keys |
| PostgreSQL + pgvector | PARTIAL | migration + adapter; no live PG in dev env, SQLite fallback |
| OCR + visual brand impersonation | COMPLETE / OCR PARTIAL | visual tests pass; OCR needs tesseract binary |
| ClamAV / YARA / sandbox | COMPLETE adapters / PARTIAL engines | unconfigured-honest; YARA match test skipped (yara-python absent) |
| MIME + SPF/DKIM/DMARC | COMPLETE / DKIM RSA PARTIAL | needs cryptography for RSA verify |
| SOC incidents + timeline + SLA | COMPLETE | tests/test_v5_soc.py 11/11 |
| Multi-tenancy org isolation + RBAC | COMPLETE (graph/feedback scoping PARTIAL) | test_v5_soc.py |
| Monitoring /metrics, deep health, backup/restore | COMPLETE | test_v5_soc.py |
| Full suite | 163 passed, 1 skipped | pytest 2026-12-23 |
