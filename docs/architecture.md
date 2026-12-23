# Architecture

## Flow

```
            ┌──────────────────────── deterministic agents ───────────────────────┐
input ──► ingestion/redaction ──► URL/domain ─┐
 (URL,        (local only)        email auth ─┤
  text,                           content ────┼──► evidence[] ──► consensus ──► report
  email,                          attachment ─┤        ▲              ▲
  attachments)                    threat intel┘        │              │
                                              redacted evidence   risk score
                                                       │         (60% evidence,
                                            ┌──────────┴──────────┐  40% LLM)
                                            │ OpenAI analyst      │
                                            │ Claude analyst      │  (parallel,
                                            └─────────────────────┘   independent)
```

## Design rules

1. **Evidence first.** Every deterministic signal is a weighted, named
   `Evidence` item. The final score must be explainable from the report
   alone.
2. **The LLM advises, it does not decide.** LLM opinions contribute 40% of
   the score at most. With no keys the system still works (no-API mode).
3. **Untrusted content stays data.** Suspicious text is wrapped in an
   `<untrusted_message>` block, the analyst has no tools, and its JSON
   output is schema-validated and clamped before use.
4. **Privacy before egress.** Secrets, cards, phone numbers and email
   local-parts are redacted before anything is sent to a provider. Email
   domains are kept because they are a detection signal.
5. **No live contact with the suspect.** The core does not fetch URLs,
   submit forms, or execute attachments.

## Dual-provider consensus

- Both keys configured + `auto`/`parallel`: OpenAI and Claude analyse the
  same redacted evidence independently and concurrently.
- Agreement raises report confidence; disagreement keeps the deterministic
  evidence as the anchor rather than picking a model at random.
- `fallback`: providers are tried in order; a failure is recorded in the
  report (`llm_opinions[].error`) and the next provider answers.
- A provider failure never fails the whole analysis.

## Deep-scan safe-fetch adapter (implemented, opt-in)

Live URL inspection is implemented in `app/deep_scan.py` as an opt-in,
isolated sandbox. Its guarantees:

- Resolve DNS first; refuse private, loopback, link-local and reserved IPs.
- Re-validate the destination on **every** redirect (DNS-rebinding defence).
- Cap redirects, response size and total time; download to memory only.
- Never submit forms, never send credentials or cookies, use a throwaway
  user-agent, and run with no route to internal services.
