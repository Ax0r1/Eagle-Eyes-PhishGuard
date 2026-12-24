# Known limitations (v1.0)

- **No tool catches everything.** Evaluation numbers come from the
  project's own labelled set (see `docs/evaluation.md`); they are not a
  real-world accuracy guarantee. Held-out paraphrases that avoid known
  formulations can still score benign — hence the LLM, domain-intel and
  threat-feed layers.
- **Phrase and pattern lists decay.** Gulf scam families and brand
  lists need continuous updates as lures evolve.
- **External intelligence is opt-in.** URLhaus, PhishTank, Google Safe
  Browsing and VirusTotal adapters report `unconfigured` until the
  operator supplies keys; an unconfigured or failed lookup is never
  treated as "clean".
- **Single-operator security model.** API keys with three roles, rate
  limiting and a hash-chained audit log are implemented; multi-tenancy,
  SSO/MFA and per-organisation isolation are not.
- **SQLite storage.** Case history, feedback and audit records suit a
  single deployment; high-volume multi-instance use needs PostgreSQL
  and shared rate-limit/audit backends.
- **Attachments are metadata-only.** Files are fingerprinted, never
  executed or unpacked; there is no ClamAV/YARA scanning yet.
- **No live messaging-platform access.** Telegram/WhatsApp content can
  be pasted or shared as text/screenshots; there is no authorised Bot
  API or Business Platform integration yet, and private messages are
  never accessed.
- **OCR is bring-your-own.** Screenshot text is accepted directly; the
  optional Tesseract adapter needs the `ocr` extra and language data.
- **Response is advisory.** The platform recommends allow / warn /
  quarantine / report; it does not block, delete or reset anything in
  external systems.
