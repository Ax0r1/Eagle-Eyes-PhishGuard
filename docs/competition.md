# Eagle-Eyes PhishGuard — Competition Submission Pack

A local-first, multi-agent, bilingual (Arabic/English) anti-phishing
system that explains every verdict, works with OpenAI and/or Claude in
parallel consensus, and keeps protecting users with no API key and no
network at all.

---

## 1. Problem statement

Phishing in the UAE is localised. Lures impersonate the institutions
residents actually use — banks (Emirates NBD, ADCB, FAB, Mashreq),
delivery services (Emirates Post, Aramex), telecoms (etisalat), and
government identity (UAE PASS) — and they arrive in Arabic as often as in
English, through SMS, WhatsApp, social media and search results, not
only email. A second, growing pattern is recruitment fraud: job ads on
social platforms that collect CVs and identity documents through
personal free-mail addresses, sometimes charging applicants a fee.

Existing defences leave gaps that this project targets:

- **Language gap.** Most consumer phishing tools are English-first;
  Arabic urgency, credential and payment lures are under-detected.
- **Explanation gap.** A red/green verdict teaches the user nothing.
  People repeat the mistake on the next lure that looks slightly
  different.
- **Privacy gap.** Cloud scanners ask users to upload the very message
  that may contain their personal data to a third party.
- **Coverage gap.** A link checker does not see the screenshot of a job
  ad, the email headers, or the attachment name — each channel needs its
  own specialist check, and the signals must be combined.

Eagle-Eyes PhishGuard is built for exactly this shape of problem:
multi-channel, Arabic-first, explainable, and private by design.

## 2. Solution overview

The user submits whatever they received — a URL, a message, a screenshot,
email headers, or attachment metadata — through a bilingual web
dashboard, a Chrome extension, a CLI, or an HTTP API. A team of
specialist agents inspects it in parallel, each emitting weighted,
human-readable evidence. Two independent LLM analysts (OpenAI-compatible
and Claude) can review the redacted evidence and vote; a consensus agent
combines deterministic evidence (60%) with LLM opinion (40%) so the
model is never the sole decision-maker. The output is a verdict
(`benign` / `suspicious` / `phishing`), a 0–100 risk score, the evidence
behind it, and a recommended action (`allow` / `warn` / `quarantine` /
`report`).

Three operating modes, same interface:

| Mode | When | Behaviour |
| --- | --- | --- |
| Dual-LLM consensus | Both API keys configured | OpenAI and Claude analyse independently, in parallel; agreement raises confidence, disagreement falls back to deterministic evidence |
| Single LLM | One key configured | That provider reviews the evidence |
| Deterministic offline | No keys / no network | Specialist agents only — full verdict and evidence, zero external calls |

## 3. Architecture

```
                ┌─────────────────────────────────────────────┐
  Dashboard ───►│                                             │
  Extension ───►│  Orchestrator                               │
  CLI / API ───►│   ├─ Ingestion & Privacy (redaction)        │
                │   ├─ URL & Domain agent                     │
                │   ├─ Email Authentication agent             │
                │   ├─ Content & Brand agent (EN/AR/FA)       │
                │   ├─ Attachment agent (metadata only)       │
                │   ├─ Threat Intel agent                     │
                │   ├─ Job Scam agent (EN/AR/FA)              │
                │   ├─ OpenAI analyst ──┐                     │
                │   ├─ Claude analyst ──┴─► Consensus & Risk  │
                │   └─ Reporter (evidence + action)           │
                └─────────────────────────────────────────────┘
```

Design principles:

- **Defensive only.** The system never sends phishing, never submits
  credentials, never executes attachments, and never fetches a
  suspicious URL in its core path.
- **Untrusted input stays untrusted.** Message content is framed as data
  for the LLM analysts; a prompt-injection attempt inside a lure is
  itself detected and scored as hostile evidence.
- **Privacy before analysis.** Secrets and PII are redacted before any
  LLM call; keys come only from the environment and are never logged or
  returned by the API.
- **Explainable by construction.** Every point of the score traces to a
  named evidence item a judge — or a victim — can read.
- **Zero-dependency core.** Python 3.11+ standard library; FastAPI,
  OCR and the dashboard are optional layers. It runs on a laptop in the
  judging room with no internet.

Components delivered: multi-agent backend and HTTP API, bilingual
RTL web dashboard, Manifest V3 Chrome extension with offline fallback
and in-page warning banner, screenshot OCR ingestion (Arabic/English), CLI, Docker image, CI with lint and tests, and a labelled
evaluation harness (`scripts/evaluate.py`, results in
`docs/evaluation.md`).

## 4. Differentiators

1. **Dual-LLM consensus, not single-model trust.** Two independent
   providers review the same redacted evidence; the deterministic
   agents anchor the verdict, so a fooled or unavailable model cannot
   silently flip a decision.
2. **Arabic-first detection.** Urgency, credential, payment and
   recruitment-fraud signals in Arabic, UAE brand
   impersonation (banks, Emirates Post, Aramex, etisalat, UAE PASS),
   and an RTL bilingual interface — not a translated afterthought.
3. **Every channel, one verdict.** URL structure, email authentication
   (SPF/DKIM/DMARC, Reply-To/Return-Path mismatch, display-name
   spoofing), message content, attachment metadata, screenshots and
   job-scam patterns are scored together instead of in silos.
4. **Explainable evidence.** The report names each signal and its
   weight — a teaching tool for the public and an audit trail for a
   security team.
5. **Privacy and offline operation.** Local-first, bring-your-own-key,
   redaction before any external call, and a deterministic mode that
   needs no key and no network — suitable for sensitive environments.
6. **Protection where the click happens.** The browser extension warns
   in-page, in Arabic or English, before credentials are typed, and
   keeps working offline if the local API is down.

## 5. Demo script (5 minutes)

Preparation: API running locally, dashboard open, extension loaded
unpacked, terminal ready. All demo inputs use fake/example domains.

1. **The lure (60s).** Paste the bank-impersonation URL
   `https://emiratesnbd-secure.example.top/login/verify` into the
   dashboard. Show the verdict, score, and evidence list: brand name on
   an unrelated domain, high-abuse TLD, credential-themed path. Switch
   the interface to Arabic and show the same report in RTL.
2. **The real site (30s).** Analyse `https://www.emiratesnbd.com/en`.
   Benign, near-zero score — the system checks *where* a brand appears,
   not merely that it appears, so legitimate banking is not blocked.
3. **The screenshot (60s).** Submit the Arabic cashier job ad
   (screenshot/OCR text): salary bait, no experience required, CV
   requested to a personal Gmail with random digits. Show the Job Scam
   agent's evidence and the `warn` recommendation. This is the pattern
   residents actually forward to each other.
4. **The message (60s).** Analyse the Arabic urgency message
   ("سيتم إغلاق حسابك خلال 24 ساعة… أدخل الرمز وكلمة المرور"). Show
   credential-request and urgency evidence, then enable both LLM keys
   and show the two analysts' independent opinions and the consensus.
5. **The browser (60s).** Open a lookalike test page with the extension
   installed: the red bilingual banner appears before any typing.
   Stop the local API and click the extension — it falls back to
   offline mode and says so.
6. **The numbers (30s).** Run `python scripts/evaluate.py` live: 132
   labelled cases including 20 hard negatives, confusion matrix,
   precision/recall — and state the honest caveat from
   `docs/evaluation.md`: 100% on our curated, calibrated set is not a
   real-world guarantee. We show our method and limitations, not just
   a score.

## 6. Judging-criteria mapping

> Mapped to the criteria typical of public-sector innovation
> competitions; confirm wording against the official rules of the
> specific edition entered.

| Criterion | How Eagle-Eyes PhishGuard addresses it |
| --- | --- |
| Problem relevance & impact | Targets UAE-localised lures (banks, delivery, UAE PASS, Arabic job scams) across the channels residents actually receive them on |
| Innovation | Dual-LLM parallel consensus anchored by deterministic agents; Arabic-first multi-channel evidence fusion; prompt-injection-as-evidence |
| Technical quality | Zero-dependency core, typed contracts, unit tests, CI, Docker, SSRF-aware design, redaction pipeline |
| Usability & accessibility | Bilingual RTL dashboard and extension, plain-language evidence, one-click tab check, offline fallback |
| Privacy & safety | Local-first, bring-your-own-key, redaction before LLM calls, defensive-only, no credential handling |
| Feasibility & scalability | Runs on a laptop today; API-first design plugs into SOC/ticketing and threat-intel feeds tomorrow |
| Presentation & evidence | Live demo on fake-but-realistic cases, reproducible evaluation harness, documented limitations |

## 7. Roadmap

Delivered in v2.0: deep-scan sandbox, domain-age/DNS/TLS checks,
threat-intel feed import, `.eml` ingestion, case history with
HTML/STIX/CSV export, 11 Gulf scam-pattern families, 132-case
evaluation.

Delivered after v2.0: QR-code (quishing) decoding, bundled
Arabic+English OCR in the Docker image, visual brand-similarity agent,
threat graph/campaigns, SOC incidents, multi-tenancy, STIX/TAXII and
SIEM/SOAR adapters, PostgreSQL/pgvector schema and Redis job queue
(see `docs/feature-matrix.md` for PARTIAL items needing live servers).

- **Longer term:** community reporting flow aligned with official UAE
  reporting channels, and a larger, continuously updated Arabic
  evaluation corpus from real (redacted) lures.

## 8. الملخص التنفيذي (Arabic executive summary)

**عين الصقر — حارس التصيّد (Eagle-Eyes PhishGuard)** منظومة دفاعية
متعددة الوكلاء لكشف التصيّد الاحتيالي، مصممة خصيصاً لبيئة دولة
الإمارات: فهي ترصد انتحال البنوك المحلية وخدمات التوصيل والهوية
الرقمية (UAE PASS)، وتفهم مؤشرات الاحتيال بالعربية والإنجليزية
بما في ذلك إعلانات التوظيف الوهمية التي تجمع السير الذاتية
والوثائق عبر بريد شخصي.

يحلّل النظام الرابط أو الرسالة أو لقطة الشاشة أو بيانات البريد
الإلكتروني أو المرفقات عبر وكلاء متخصصين، ثم يمكن لنموذجين مستقلين من
نماذج اللغة الكبيرة (OpenAI وClaude) مراجعة الأدلة بالتوازي، على أن
يبقى القرار النهائي مرتكزاً على أدلة حتمية قابلة للتفسير، لا على رأي
نموذج واحد. يعمل النظام محلياً بالكامل، ويحذف البيانات الحساسة قبل أي
اتصال خارجي، ويستمر في الحماية دون مفاتيح ودون شبكة. وتشمل المنظومة
لوحة تحكم ثنائية اللغة تدعم الاتجاه من اليمين إلى اليسار، وامتداداً
للمتصفح يحذّر المستخدم داخل الصفحة المشبوهة قبل إدخال بياناته، إضافة
إلى مجموعة تقييم مصنّفة لقياس الدقة بشفافية.

الهدف بسيط: أن يفهم كل مقيم في الإمارات — بالعربية أو الإنجليزية —
لماذا يبدو الرابط أو الرسالة احتيالياً، قبل أن يضغط، لا بعد أن يخسر.
