# Evaluation

How Eagle-Eyes PhishGuard performs on a labelled case set, measured
honestly — including where it is weak.

## Method

- **Case set:** `data/eval_cases.json` — 54 hand-labelled cases
  (22 phishing, 13 suspicious, 19 benign) covering URL impersonation
  including UAE brands, legitimate sites, Arabic/Persian/English scam
  messages, job scams, email-authentication failures and attachment
  signals. Malicious-looking cases use only fake/example domains; there
  are no real phishing URLs, credentials or personal data in the set.
- **Harness:** `scripts/evaluate.py` runs every case through the
  Orchestrator in **deterministic mode** (`use_llm=False`, no network,
  no API keys), so results are reproducible by anyone:

  ```bash
  python scripts/evaluate.py          # human-readable report
  python scripts/evaluate.py --json   # machine-readable, incl. failures
  ```

- **Metrics:** exact-label accuracy, a 3×3 confusion matrix, and
  precision/recall/F1 for the binary task that matters most to a user —
  *flagged* (phishing or suspicious) versus *benign*.
- **Run recorded here:** 2026-12-23, deterministic mode. Re-run the
  harness after any scoring change; the numbers below are a snapshot,
  not a claim carved in stone.

## Results

After a calibration pass driven by this harness (see below):

| Metric | Value |
| --- | --- |
| Cases | 54 |
| Exact-label accuracy | **88.9% (48/54)** |
| Precision (flagged vs benign) | **1.000** (0 false positives) |
| Recall (flagged vs benign) | **1.000** (35/35 flagged) |
| F1 | **1.000** |

Confusion matrix (rows = label, columns = predicted):

|  | phishing | suspicious | benign |
| --- | ---: | ---: | ---: |
| **phishing** | 17 | 5 | 0 |
| **suspicious** | 1 | 12 | 0 |
| **benign** | 0 | 0 | 19 |

Per-category exact-label accuracy:

| Category | Correct |
| --- | --- |
| email_auth | 5/5 |
| job_scam | 5/5 |
| legit_url | 8/8 |
| message_en | 7/7 |
| attachment | 5/6 |
| mixed | 3/4 |
| message_ar | 2/3 |
| url_impersonation | 12/14 |
| message_fa | 1/2 |

## Calibration story (why the harness exists)

The first recorded run scored 63.0% exact-label accuracy with recall
0.771: the evidence was being found, but weights were too conservative
(URL-only brand impersonation scored 51, below the 65 phishing
threshold), UAE PASS and Aramex were missing from the brand table, and
digit-substitution typosquats (`paypa1`) were missed. Fixes, each
validated case-by-case against this set: stronger brand-impersonation /
credential / urgency weights, UAE PASS + Aramex brands, leet-normalised
typosquat matching, and single strong signals (shortener, Reply-To
mismatch, macro document) now reach the warn threshold. Result:
88.9% exact, no false positives, nothing malicious labelled benign.

**Remaining weaknesses (the honest part)**

1. **Message-only lures** (Arabic/Persian urgency + credential request,
   no link) land at `suspicious` (50), one notch below `phishing`.
   The user is warned; severity is soft. Dual-LLM consensus is the
   intended lift here, unmeasured in deterministic mode.
2. **Single-signal attachment** (executable alone, 50) is `suspicious`,
   not `phishing`, until combined with message context.
3. **One over-severity case:** a generic credential lure with no brand
   scored 75 (`phishing`) against a `suspicious` label — the safe
   direction to err, but recorded.

## Limitations of this evaluation

- **Small, hand-built set.** 54 cases written by the developers cannot
  estimate real-world accuracy; they are a regression suite and a
  calibration tool, not a benchmark. A larger corpus of real (safely
  redacted) UAE lures is the top data priority.
- **Deterministic mode only.** LLM analysts are excluded so results are
  reproducible without keys. Dual-LLM consensus is expected to raise
  severity accuracy on message cases, but that is unmeasured here and
  we do not claim a number for it.
- **No network signals.** Domain age, DNS, TLS and live threat-intel
  feeds are not exercised; URL cases are judged on structure alone,
  which is the hardest setting for impersonation detection.
- **Labels are judgement calls.** The phishing/suspicious boundary is
  inherently fuzzy; exact-label accuracy punishes one-notch
  disagreements that still protect the user. That is why the binary
  flagged-vs-benign metrics are reported alongside.
- **Adversarial drift.** Attackers adapt; weights tuned to this set
  will decay. The harness exists so decay is measured, not guessed.

## Reproducing

```bash
cd Eagle-Eyes-PhishGuard
python scripts/evaluate.py
```

The harness prints every failure with its evidence codes, so a scoring
change can be judged case by case instead of by a single percentage.
