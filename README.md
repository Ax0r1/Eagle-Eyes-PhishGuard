<p align="center"><img src="docs/assets/phishguard-poster.svg" alt="Eagle-Eyes PhishGuard — 18-agent anti-phishing shield for the UAE" width="520"></p>

# Eagle-Eyes-PhishGuard — عين الصقر

[![CI](https://github.com/Ax0r1/Eagle-Eyes-PhishGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Ax0r1/Eagle-Eyes-PhishGuard/actions/workflows/ci.yml)
![Version 1.0](https://img.shields.io/badge/version-1.0-gold)
![18 specialist agents](https://img.shields.io/badge/specialist%20agents-18-0a66c2)
![332 verified entities](https://img.shields.io/badge/verified%20UAE%20entities-332-0a66c2)
![37 Gulf scam families](https://img.shields.io/badge/Gulf%20scam%20families-37-c0392b)
![196 tests](https://img.shields.io/badge/tests-196%20passing-brightgreen)
![MIT License](https://img.shields.io/badge/license-MIT-blue)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Arabic and English](https://img.shields.io/badge/languages-Arabic%20%2F%20English-gold)

[Live SOC console](https://ax0r1.github.io/Eagle-Eyes-PhishGuard/) · [How to use it](#how-to-use-it--كيف-تستخدمه) · [The 18 agents](#agents) · [Official-number directory](#official-number-directory-332-entities) · [For developers](#for-developers-and-organisations) · [Evaluation](docs/evaluation.md) · [Feature matrix](docs/feature-matrix.md) · [Honest limits](docs/limitations.md) · [Security](SECURITY.md)

**Eighteen specialist agents watch every link, message, call and QR code — and explain every point of the score.**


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

## How to use it — كيف تستخدمه

No account and no API key are needed for everyday checks. Choose whichever
way suits you:

### 1. On the website — nothing to install

1. Open the live site: **https://ax0r1.github.io/Eagle-Eyes-PhishGuard/**
2. Paste the suspicious **link or message**, or upload a **screenshot** or
   **QR code**, or enter the **phone number** (and, if the caller claimed to
   be an organisation, its name).
3. Press **RUN ANALYSIS**. You get a clear risk score, the evidence behind
   it, and what to do next.
4. On your phone, use your browser's **Add to Home Screen** so PhishGuard
   sits on your home screen like an app and opens in one tap.

### 2. Android app — PHISH-GUARD

Install the **PHISH-GUARD** Android app, then:

- **Share to check:** in WhatsApp, SMS or any other app, tap **Share** on a
  suspicious link or message and choose **PHISH-GUARD** — the verdict appears
  without copying and pasting.
- **Live Call Check:** if a suspicious call comes in, open the app, turn on
  the speakerphone and press the Live Call Check button. The call is analysed
  **on your phone only** — no audio or transcript is sent anywhere or stored,
  and the transcript is deleted after the analysis. Numbers saved in your
  contacts never trigger a warning.

### 3. For organisations — server / computer install

Companies, SOC teams and government entities can run PhishGuard on their own
server or computer, with the dashboard, API and SOC reporting. See
[For developers and organisations](#for-developers-and-organisations) below.

<div dir="rtl" lang="ar">

### بالعربية — ثلاث طرق بسيطة

**١. من الموقع مباشرة، دون تثبيت:** افتح
https://ax0r1.github.io/Eagle-Eyes-PhishGuard/ والصق الرابط أو الرسالة
المشبوهة، أو ارفع لقطة شاشة أو رمز QR، أو أدخل رقم الهاتف (واسم الجهة التي
ادّعى المتصل أنه منها إن وُجد)، ثم اضغط **RUN ANALYSIS** لتحصل على درجة
الخطر والأدلة والخطوة التالية. وعلى هاتفك اختر **Add to Home Screen** من
المتصفح ليصبح كتطبيق على شاشتك الرئيسية.

**٢. تطبيق أندرويد PHISH-GUARD:** بعد التثبيت، شارك أي رابط أو رسالة مشبوهة
من واتساب أو الرسائل النصية عبر زر **Share** واختر **PHISH-GUARD** لتظهر
النتيجة فوراً. وللمكالمات المشبوهة افتح التطبيق وشغّل مكبر الصوت واضغط زر
فحص المكالمة المباشر؛ يتم التحليل على هاتفك فقط، ولا يُرسل أي صوت أو نص
إلى أي جهة ولا يُحفظ، ويُحذف النص بعد التحليل. والأرقام المحفوظة في جهات
اتصالك لا تُطلق أي تحذير.

**٣. للجهات والشركات:** يمكن تشغيل PhishGuard على خادم الجهة أو أجهزتها مع
لوحة التحكم وواجهة API وتقارير مركز العمليات، كما في قسم المطوّرين
والجهات بالأسفل.

</div>

## Agents

| # | Agent | Role |
| --- | --- | --- |
| 01 | URL & Domain | Brand impersonation, typosquats, homograph/punycode, shorteners, IP hosts, `@`-hidden hosts, risky TLDs |
| 02 | Email Authentication | SPF/DKIM/DMARC results, From/Reply-To/Return-Path mismatch, display-name spoofing |
| 03 | Content & Brand | Urgency/threats, credential & OTP requests, unusual payment requests, link-text mismatch, quishing, prompt injection aimed at an AI reviewer |
| 04 | Attachment | Double extensions, executables/scripts, macro documents, protected archives — static metadata only |
| 05 | Threat Intel | Known-bad URL/domain matching from operator-supplied local feeds (txt/CSV/URLhaus format) |
| 06 | Job Scam | Recruitment fraud: CV/document requests to personal free-mail, random-digit mailboxes, salary-with-no-experience bait, applicant fees (Arabic/English) |
| 07 | Domain Intel | Opt-in DNS, TLS certificate and domain-age (RDAP) checks with SSRF protections; never fetches the suspicious page |
| 08 | Deep Scan | SSRF-safe page inspection: credential/card/OTP forms, cross-host form posts, hidden redirects — no JS, no form submission |
| 09 | Phone Number | Official UAE helpline allowlist (999/998/997/901 and more), UAE numbering-plan checks, premium-rate callback and helpline-lookalike patterns |
| 10 | QR Payload | Decoded QR payloads (quishing) routed through the URL/text agents, plus Wi-Fi/payment/call payload detection |
| 11 | BEC / Payment Fraud | Invoice redirection, bank-detail change requests, executive impersonation |
| 12 | Attachment Intel | Archive, macro and magic-byte analysis of suspicious files — never executed |
| 13 | Identity | Lookalike accounts and session-theft lures |
| 14 | Voice Vishing | Call-transcript analysis for impersonation and pressure scripts (Arabic/English) |
| 15 | Visual Brand | Screenshot OCR (Arabic/English), perceptual hash and colour comparison against brand references |
| 16 | Malware Scan | Guarded ClamAV / YARA / sandbox indicators where the operator provides them |
| 17 | OpenAI Analyst | Independent LLM opinion over the collected, redacted evidence |
| 18 | Claude Analyst | Independent LLM opinion over the collected, redacted evidence |

Around the fleet: an **Orchestrator** runs the agents and owns the final
verdict, **Ingestion & Privacy** redacts secrets/PII before any LLM call,
**Consensus & Risk** combines deterministic evidence (60%) with LLM
opinions (40%), and the **Reporter** produces the explainable report with
a recommended action: `allow`, `warn`, `quarantine` or `report`.

The LLM is never the sole decision-maker, and suspicious content is always
framed as untrusted data so prompt injection inside a phishing message
cannot steer the analyst.

## Official-number directory (332 entities)

Claimed-organisation verification against **332 verified federal and
seven-emirate entities / 403 official numbers**, sourced only from official
channels. If a caller claims to be an organisation but the number does not
match its official number, the verdict says so plainly and shows the real
official number. A matching number still carries a caller-ID spoofing
warning with a behaviour checklist (OTP/PIN requests, money to a "safe
account", pressure, secrecy, install-app/share-screen) — because a
displayed number can be spoofed. Entities whose numbers could not be
verified from official sources are skipped, never guessed.

**37 Gulf scam families** are built into the analyser — bank freeze, Salik
and traffic fines, delivery fees, UAE Pass expiry, job scams, telecom
points, prizes, investment doubling, task scams, utility disconnection
and more — in Arabic and English.

## LLM modes

| `PHISHGUARD_LLM_MODE` | Behaviour |
| --- | --- |
| `auto` (default) | Both keys → parallel consensus; one key → that provider; none → deterministic no-API mode |
| `parallel` | Run every configured provider at once and reconcile |
| `fallback` | Try providers in order until one answers |
| `openai` / `claude` | Force a single provider |
| `off` | Deterministic agents only |

## For developers and organisations

Everything below this line is the technical side — dashboard, command line,
API and Docker — for developers and organisations running PhishGuard on
their own server or computer. Everyday users do not need any of it; the
website and the app above are enough.

### Quick start (dashboard)

```bash
pip install -e '.[api]'
uvicorn app.main:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000 — Arabic/English dashboard with history,
# downloadable reports and sample cases
```

Or with Docker: `docker compose up --build`.

## Platform security, integrations and feedback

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

## Phone, QR, PWA and feed import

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

## عين الصقر — ملخص بالعربية

منصة دفاعية محلية أولاً ضد التصيّد، مبنية للإمارات وبالعربية والإنجليزية.
ثمانية عشر وكيلاً متخصصاً يفحصون الروابط والرسائل والمكالمات ورموز QR
ولقطات الشاشة، ويشرحون كل نقطة في درجة الخطر بالأدلة. دليل الأرقام
الرسمية يضم **٣٣٢ جهة موثقة / ٤٠٣ أرقام رسمية** من الجهات الاتحادية
والإمارات السبع: إذا ادّعى المتصل أنه جهة رسمية ورقمه لا يطابق الرقم
الرسمي، يظهر الحكم صريحاً مع الرقم الحقيقي. وتغطي المنصة **٣٧ عائلة
احتيال خليجية**، مع فحص OCR عربي/إنجليزي داخل المتصفح، وتطبيق ويب قابل
للتثبيت، ولوحة SOC ثنائية اللغة. أداة دفاعية فقط: لا ترسل رسائل تصيّد،
ولا تقدّم بيانات اعتماد، ولا تنفّذ مرفقات.

## License

MIT. See [LICENSE](LICENSE).

## SOC incidents, multi-tenancy, observability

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
