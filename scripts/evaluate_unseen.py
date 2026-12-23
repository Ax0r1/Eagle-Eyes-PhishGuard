"""Evaluate against the UNSEEN adversarial set (data/eval_unseen.json).

This set was written after the engine was frozen and was not used to
calibrate weights or phrase lists. Results are reported exactly as
measured — including failures — and are not a real-world accuracy
claim. Do not tune the engine against this set; write a new unseen
set instead, or the measurement stops being independent.

Also reports campaign-separated behaviour: every case carries a
campaign tag (lure family), per-campaign accuracy is shown, and a
deterministic campaign-separated split is demonstrated with zero
campaign overlap between partitions.

Usage:
    python scripts/evaluate_unseen.py [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import evaluate as curated  # noqa: E402  (scripts/evaluate.py harness)
from app.graph_v6 import campaign_separated_split  # noqa: E402

DEFAULT = Path(__file__).resolve().parent.parent / "data" / "eval_unseen.json"


def run_unseen(path: Path = DEFAULT) -> dict:
    cases = curated.load_cases(path)
    result = curated.run(cases)
    by_id = {row["id"]: row for row in result["rows"]}
    per_campaign: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "correct": 0, "flagged_correct": 0})
    for case in cases:
        row = by_id[case["id"]]
        bucket = per_campaign[case.get("campaign", "untagged")]
        bucket["total"] += 1
        bucket["correct"] += int(row["correct"])
        bucket["flagged_correct"] += int(
            (row["label"] in curated.FLAGGED)
            == (row["predicted"] in curated.FLAGGED))
    split = campaign_separated_split(cases)
    result["per_campaign"] = dict(sorted(per_campaign.items()))
    result["campaign_split"] = {
        "train_cases": len(split["train"]),
        "test_cases": len(split["test"]),
        "train_campaigns": split["train_campaigns"],
        "test_campaigns": split["test_campaigns"],
        "campaign_overlap": split["campaign_overlap"],
    }
    result["set"] = "unseen (not used for calibration)"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=DEFAULT)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run_unseen(args.cases)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    print("UNSEEN adversarial set — not used for calibration; "
          "results as measured, not a real-world claim.")
    curated.print_report(result)
    print()
    print("Per-campaign exact-label accuracy")
    for campaign, bucket in result["per_campaign"].items():
        print(f"  {campaign:<28} {bucket['correct']}/{bucket['total']}")
    split = result["campaign_split"]
    print()
    print(f"Campaign-separated split: train {split['train_cases']} cases / "
          f"{len(split['train_campaigns'])} campaigns, "
          f"test {split['test_cases']} cases / "
          f"{len(split['test_campaigns'])} campaigns, "
          f"overlap {split['campaign_overlap']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
