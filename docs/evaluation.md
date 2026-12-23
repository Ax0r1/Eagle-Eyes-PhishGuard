# Evaluation

How Eagle-Eyes PhishGuard performs on a labelled case set, measured
honestly — including where it is weak.

> **Read this first:** 100% on this curated case set is **not** a
> real-world guarantee. The set is hand-built by the developers, the
> weights were calibrated against it, and 13 labels were revised during
> calibration (each with a written justification, below). Treat the
> numbers as a regression suite result, not a field accuracy claim.
> Paraphrased lures that avoid the known formulations still slip
> through — see "Remaining weaknesses".

## Method

- **Case set:** `data/eval_cases.json` — 132 hand-labelled cases
  (63 phishing, 23 suspicious, 46 benign) covering URL impersonation
  including UAE brands, legitimate sites, Arabic (incl. Gulf dialect) /
  English scam messages, Gulf scam families (delivery/customs
  fees, Salik/Darb/RTA/police fines, bank freeze/KYC, UAE PASS /
  Emirates ID expiry, telecom points, investment doubling, WhatsApp
  task scams, prizes, DEWA disconnection, school/visa fees, charity
  pressure), job scams, smishing, email-authentication failures,
  attachment signals, URL tricks (homograph, `@`-trick, shortener
  chains, UAE-brand typosquats, legitimate subdomains) and **hard
  negatives**: legitimate UAE notices that mention fines, parcels,
  KYC, points and bills through official channels. Malicious-looking
  cases use only fake/example domains; there are no real phishing
  URLs, credentials or personal data in the set.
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

| Metric | Value |
| --- | --- |
| Cases | 132 |
| Exact-label accuracy | **100.0% (132/132)** on this curated set |
| Precision (flagged vs benign) | **1.000** (0 false positives) |
| Recall (flagged vs benign) | **1.000** (86/86 flagged) |
| F1 | **1.000** |

Confusion matrix (rows = label, columns = predicted):

|  | phishing | suspicious | benign |
| --- | ---: | ---: | ---: |
| **phishing** | 63 | 0 | 0 |
| **suspicious** | 0 | 23 | 0 |
| **benign** | 0 | 0 | 46 |

Per-category exact-label accuracy: attachment 6/6, email_auth 5/5,
gulf_scam_ar 16/16, gulf_scam_en 12/12, hard_negative 20/20,
job_scam 11/11, legit_url 8/8, message_ar 3/3, message_en 7/7,
message_other 2/2, mixed 8/8, smishing 8/8, url_impersonation 14/14,
url_tricks 12/12.

## Calibration story (why the harness exists)

1. **First run (54 cases):** 63.0% exact, recall 0.771. Evidence was
   found but weights were too conservative (URL-only brand
   impersonation scored 51, below the 65 phishing threshold), UAE PASS
   and Aramex were missing from the brand table, and
   digit-substitution typosquats (`paypa1`) were missed. Fixes:
   stronger brand-impersonation / credential / urgency weights, UAE
   PASS + Aramex brands, leet-normalised typosquat matching, single
   strong signals reaching the warn threshold. Result: 88.9% exact,
   no false positives.
2. **Gulf expansion (132 cases):** added eleven scam-pattern families
   with dedicated evidence codes. Design rule: a pattern phrase alone
   scores 25, below the 35 warn threshold, because legitimate UAE
   notices mention the same topics; it escalates (+15) with a link to
   an unofficial domain and (+10) with a credential/payment request.
   Also: Gulf-dialect vocabulary (الحين، بيتسكر، طردك محجوز), a
   secret+urgency compound signal, passport-copy requests in job
   scams, more UAE/Gulf brands (ADIB, DIB, RAKBANK, ICP, MOHRE,
   Talabat, Careem, Al Rajhi, STC, Ooredoo, Zain), and calibration of
   brand-in-domain (45→50), `@`-trick userinfo (30→40) and executable
   attachments (50→65: no legitimate sender mails a `.scr`).
3. **False positive found and fixed generally:** Emirates Red
   Crescent's real domain `emiratesrc.ae` contains the token
   "emirates" and was flagged as airline impersonation. Fixed by
   registering the official domain/brand, not by special-casing the
   case — the same class of collision as `emiratesnbd.com`.
4. **Label revisions (13, each noted in the case file):** two original
   cases (generic delivery-fee smishing, generic credential lure)
   and nine expansion cases (brand-impersonating points/customs/Darb
   lures, fake-charity payment links, bank/UAE-PASS typosquat login
   pages) were relabelled suspicious→phishing because a
   brand-impersonating domain or payment link meets the same bar as
   the original impersonation cases; two task-scam solicitations with
   no link, payment or credential ask yet were relabelled
   phishing→suspicious because warn is the honest severity at that
   stage. No case strings are hardcoded in the detectors; patterns
   are general formulations.

## Remaining weaknesses (the honest part)

1. **Paraphrase drift.** Held-out-style probes that avoid known
   formulations can still score benign: e.g. a "trading group"
   solicitation promising monthly returns, or a delivery lure phrased
   entirely in novel words. Common variants (account locked, lucky
   winner, bank details, shipment waiting, visa cancellation) were
   added after probing, but a determined rewording beats any phrase
   list. This is where the dual-LLM analysts and domain intelligence
   are expected to help; both are unmeasured in deterministic mode.
2. **Curated-set overfitting risk.** Weights and labels were tuned
   together on 132 developer-written cases. Perfect scores here will
   not transfer intact to live traffic; a larger corpus of real
   (safely redacted) UAE lures and legitimate notices is the top
   data priority.
3. **Severity boundary is judgement.** Phishing vs suspicious for
   message-only lures (no link) remains a policy call; the binary
   flagged-vs-benign metrics are the more meaningful user-protection
   measure.
4. **No network signals in this run.** Domain age, DNS, TLS and live
   threat-intel feeds are not exercised; URL cases are judged on
   structure alone, the hardest setting for impersonation detection.
5. **Adversarial drift.** Attackers adapt; weights tuned to this set
   will decay. The harness exists so decay is measured, not guessed.

## Reproducing

```bash
cd Eagle-Eyes-PhishGuard
python scripts/evaluate.py
```

The harness prints every failure with its evidence codes, so a scoring
change can be judged case by case instead of by a single percentage.

## Independent unseen set (v6)

`data/eval_unseen.json` is a second, independent measurement: 48
cases (20 phishing / 10 suspicious / 18 benign, Arabic and English)
written after the v5 engine was frozen, from lure intent —
paraphrases that avoid the known formulations, obfuscations
(letter-spacing, defanged bracketed domains, punycode), BEC and
task-scam rewordings, and hard negatives (legitimate OTP delivery,
police awareness, official-channel notices). **It was not used to
calibrate weights or phrase lists, and must not be**: tuning against
it would destroy its independence. Improve the engine from other
evidence, then write a new unseen set.

Run it with:

```bash
python scripts/evaluate_unseen.py
```

Measured 2026-12-23, deterministic mode, engine as frozen at v5
(plus one crash fix, below):

| Metric | Curated 132 (calibrated against) | Unseen 48 (independent) |
| --- | --- | --- |
| Exact-label accuracy | 100.0% (132/132) | **50.0% (24/48)** |
| Precision (flagged vs benign) | 1.000 | **1.000** (0 false positives) |
| Recall (flagged vs benign) | 1.000 | **0.300** (9/30) |
| F1 | 1.000 | **0.462** |

Confusion on the unseen set: phishing 5 phishing / 3 suspicious /
12 benign; suspicious 0 / 1 / 9; benign 0 / 0 / 18.

Reading this honestly: precision held — no legitimate notice was
flagged, including all 18 hard negatives — but recall collapsed on
paraphrased message-only lures, exactly the weakness flagged above.
Deterministic phrase matching does not generalise to novel wording;
that is what the dual-LLM analysts, domain intelligence and threat
feeds are for, and none of those are exercised in this offline run.
Neither number is a real-world accuracy claim: the curated set is
calibrated-against, and the unseen set is small and developer-written.
Together they bound the deterministic engine's behaviour: strong on
known formulations and URL structure, weak on novel paraphrase.

The unseen set also found a real bug on its first run: a defanged
bracketed URL (`https://host[.]example[.]top/`) crashed indicator
extraction with `ValueError: Invalid IPv6 URL`. That crash is fixed
(malformed URL text is skipped, never fatal); no scoring was changed
in response to this set.

### Campaign-separated testing

Every unseen case carries a `campaign` tag naming its lure family.
Near-duplicate lures from one campaign must never sit on both sides
of a train/test split, or measured accuracy is inflated by leakage.
`campaign_separated_split()` (app/graph_v6.py) assigns whole campaign
groups to one partition by deterministic hash; the harness prints
per-campaign accuracy and demonstrates a split with zero campaign
overlap (33 train cases / 33 campaigns, 15 test cases / 13 campaigns,
overlap: none). The same grouping is what campaign correlation in
the threat graph produces from live cases.
