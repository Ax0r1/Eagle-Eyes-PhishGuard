# Eagle-Eyes-PhishGuard

A local-first, multi-agent **defensive anti-phishing** analyser. It inspects
URLs, messages, email metadata and attachment metadata, explains every
signal it finds, and returns a risk score with a recommended action:
`allow`, `warn`, `quarantine` or `report`.

Bring your own key: it works with an **OpenAI / ChatGPT-compatible
endpoint**, with **Claude (Anthropic)**, with **both at the same time**, or
with **no API key at all** in deterministic mode.

Built Arabic-first for the UAE fraud landscape — local bank, telecom,
delivery and government impersonation, Arabic/English lures and
recruitment scams — with a bilingual (Arabic RTL / English) web
dashboard, a Chrome extension, domain intelligence and an honest,
reproducible evaluation harness (132 labelled cases incl. hard negatives;
see `docs/evaluation.md` for numbers and honest caveats).

> Eagle-Eyes-PhishGuard is a defensive tool for analysing suspicious
> content you have received or are authorised to review. It never sends
> phishing messages, never submits credentials, and never executes
> attachments.

## Agents

| Agent | Role |
| --- | --- |
| Orchestrator | Runs agents, reconciles opinions, owns the final verdict |
| Ingestion & Privacy | Normalises input; redacts secrets/PII before any LLM call |
| URL & Domain | Brand impersonation, typosquats, homograph/punycode, shorteners, IP hosts, `@`-hidden hosts, risky TLDs |
| Email Authentication | SPF/DKIM/DMARC results, From/Reply-To/Return-Path mismatch, display-name spoofing |
| Content & Brand | Urgency/threats, credential & OTP requests, unusual payment requests, link-text mismatch, quishing, prompt injection aimed at an AI reviewer |
| Attachment | Double extensions, executables/scripts, macro documents, protected archives — static metadata only |
| Threat Intel | Known-bad URL/domain matching from operator-supplied local feeds (txt/CSV/URLhaus format) |
| Deep Scan | SSRF-safe page inspection: credential/card/OTP forms, cross-host form posts, hidden redirects — no JS, no form submission |
| Domain Intel | Opt-in DNS, TLS certificate and domain-age (RDAP) checks with SSRF protections; never fetches the suspicious page |
| Job Scam | Recruitment fraud: CV/document requests to personal free-mail, random-digit mailboxes, salary-with-no-experience bait, applicant fees (English/Arabic) |
| Phone Number | Official UAE helpline allowlist (999/998/997/901, RAKTA 8001700, Aman 8002626), UAE numbering-plan checks, premium-rate callback and helpline-lookalike patterns |
| QR Payload | Decoded QR payloads (quishing) routed through the URL/text agents, plus Wi-Fi/payment/call payload detection |
| Dual LLM Analysts | Independent OpenAI and Claude opinions over the collected evidence |
| Consensus & Risk | Deterministic evidence (60%) + LLM opinions (40%); agreement raises confidence, disagreement falls back to the evidence |
| Reporter | Explainable report with evidence, indicators and a recommended action |

The LLM is never the sole decision-maker, and suspicious content is always
framed as untrusted data so prompt injection inside a phishing message
cannot steer the analyst.

## LLM modes

| `PHISHGUARD_LLM_MODE` | Behaviour |
| --- | --- |
| `auto` (default) | Both keys → parallel consensus; one key → that provider; none → deterministic no-API mode |
| `parallel` | Run every configured provider at once and reconcile |
| `fallback` | Try providers in order until one answers |
| `openai` / `claude` | Force a single provider |
| `off` | Deterministic agents only |

## Quick start (dashboard)

```bash
pip install -e '.[api]'
uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000 — Arabic/English dashboard with history,
# downloadable reports and sample cases
```

Or with Docker: `docker compose up --build`.

## Platform security, integrations and feedback — platform security, integrations and feedback

- **API-key auth with roles**: set `PHISHGUARD_API_KEYS="key:admin,key2:analyst,key3:viewer"`
  to protect the API (viewer = read, analyst = analyse/feedback,
  admin = delete). Unset = open local mode. Keys are compared in
  constant time and never logged or returned.
- **Rate limiting + security headers** on every response
  (`PHISHGUARD_RATE_LIMIT` requests/minute per key/IP, default 120).
- **Hash-chained audit log** (`PHISHGUARD_AUDIT_LOG`, JSONL): analyse,
  feedback, delete and integration lookups recorded as redacted
  summaries; tampering breaks the chain.
- **Threat-intelligence adapters**: URLhaus, PhishTank, Google Safe
  Browsing and VirusTotal (`GET /v1/integrations/status`,
  `POST /v1/integrations/lookup`). Without provider keys they report
  `unconfigured` — never a fabricated verdict.
- **Analyst feedback loop**: `POST /v1/cases/{id}/feedback` with a
  verified `phishing`/`benign` label; `GET /v1/evaluation/feedback`
  reports precision/recall over labelled cases with counts.
- **SOC dashboard panels**: case stats, recent cases, integration
  status, threat graph/campaigns and feedback evaluation, bilingual
  Arabic RTL / English.
- Honest scope: see `docs/feature-matrix.md` and `docs/limitations.md`.

## Phone, QR, PWA and feed import — phone, QR, PWA and feed import

- **Phone checker** (web + CLI `--phone` + API `phone_number`): official
  UAE helplines score benign; premium-rate callback numbers, helpline
  lookalikes and unallocated UAE prefixes are flagged with evidence.
- **QR checker** (web image decode via the native BarcodeDetector API,
  pasted payload, CLI `--qr-payload`, API `qr_payload`): the decoded
  destination is scored by the same agents as a link, with quishing
  evidence on top.
- **Installable PWA**: the web edition ships a manifest and service
  worker, so it installs to the home screen and the analyser works
  offline after first load.
- **Browser threat-feed import**: load a txt/CSV/URLhaus-style feed in
  the web console; matching domains score critical threat-intel
  evidence. The feed never leaves the device.

## Chrome extension

`extension/` contains a Manifest V3 extension that warns on suspicious
sites (offline heuristics, upgraded by the local API when running).
See `extension/README.md` for load-unpacked install steps.

## Evaluate it yourself

```bash
python scripts/evaluate.py   # 132 labelled cases, confusion matrix, F1
```

## Quick start (CLI, no key required)

```bash
git clone https://github.com/Ax0r1/Eagle-Eyes-PhishGuard.git
cd Eagle-Eyes-PhishGuard
python -m app.cli --url "https://paypal-secure-login.example.top/verify" --no-llm
```

## Analyse a screenshot

Pass OCR text you already have, or install the optional OCR extra
(Pillow + pytesseract + the Tesseract binary with `ara+eng` data):

```bash
python -m app.cli --image-text "وظيفة كاشير ... chocoalal8876@gmail.com" --no-llm
pip install -e '.[ocr]'
python -m app.cli --image screenshot.png --no-llm
python -m app.cli --eml suspicious.eml --no-llm --network-checks
```

## Configure OpenAI and/or Claude

Copy the example file and edit it locally. `.env` is git-ignored; never
commit a real key.

```bash
cp .env.example .env
```

```env
# Either, or both:
OPENAI_API_KEY=
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=

ANTHROPIC_API_KEY=
ANTHROPIC_MODEL=

PHISHGUARD_LLM_MODE=auto
```

`OPENAI_BASE_URL` may point at any OpenAI-compatible endpoint, including a
local model server. Only redacted evidence is sent to a provider.

## Run the API

```bash
pip install -e '.[api]'
uvicorn app.main:app --reload
```

```bash
curl -X POST http://127.0.0.1:8000/v1/analyze \
  -H 'Content-Type: application/json' \
  -d '{
    "url": "https://paypal-secure-login.example.top/verify",
    "text": "URGENT: your account will be closed. Verify your account and send the OTP.",
    "sender": "PayPal Support <alert@random-domain.example>",
    "reply_to": "help@other.example"
  }'
```

Check which providers are configured (never returns key material):

```bash
curl http://127.0.0.1:8000/v1/providers/status
```

## Docker

```bash
docker build -t eagle-eyes-phishguard .
docker run --rm -p 8000:8000 --env-file .env eagle-eyes-phishguard
```

## Development

The core has **zero runtime dependencies** (Python 3.11+ standard library);
FastAPI is only needed for the HTTP API.

```bash
python -m unittest discover -s tests -v
pip install -e '.[dev]'   # pytest + ruff
pytest
ruff check .
```

## Roadmap

Delivered since the first release (no longer roadmap items): SSRF-safe
deep-scan page inspection (`app/deep_scan.py`, opt-in; private-IP
blocking, redirect/size/time limits, no JS, no form submission),
QR-code decoding, bundled Arabic+English OCR in the Docker image,
threat-intel adapters, visual brand-similarity agent, and STIX/CSV/SIEM
exporters. See `docs/feature-matrix.md` for honest per-item status.

- Larger redacted UAE lure corpus for independent evaluation
- Live TAXII/MISP sync against operator-provided servers

## Security

See [SECURITY.md](SECURITY.md). Never include live credentials, personal
data, or real phishing payloads with victim data in issues or examples.

## License

MIT. See [LICENSE](LICENSE).

## SOC incidents, multi-tenancy, observability (v5)

- **Incidents**: `POST/GET/PATCH/DELETE /v1/incidents`, validated status
  workflow (`new -> triaged -> investigating -> contained -> resolved
  -> closed`, reopening allowed), assignment, severity, escalation,
  SLA due times per severity, case linking, search/filter, and an
  append-only evidence timeline (`/v1/incidents/{id}/timeline`).
- **Multi-tenancy**: cases and incidents carry `org_id`. Bind a key to a
  tenant with `PHISHGUARD_API_KEYS="key:role:org"` or send `X-Org-Id`
  with an unbound key / in open local mode. Cross-tenant reads return
  404; a bound key cannot spoof another org (403). RBAC roles
  viewer/analyst/admin and the hash-chained audit log apply as before.
- **Observability**: `GET /metrics` (Prometheus text: request counts,
  analyses by verdict, engine failures, latency histogram),
  `GET /health/deep` (database integrity, configured integrations,
  version, uptime), structured JSON logging with redaction.
- **Backup/restore**: `POST /v1/backup` and `GET /v1/backup` (admin),
  or `python scripts/backup.py create|list|restore`. Snapshots use the
  SQLite online backup API with a SHA-256 manifest; restore verifies
  checksum and integrity before replacing the database.
