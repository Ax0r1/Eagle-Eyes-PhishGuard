#!/usr/bin/env python3
"""Evaluate Eagle-Eyes-PhishGuard against the labelled case set.

Runs every case in ``data/eval_cases.json`` through the Orchestrator in
deterministic mode (``use_llm=False``, no network, no API keys) and
reports a confusion matrix, accuracy, and precision/recall/F1 for the
binary task "flagged (phishing or suspicious) vs benign", plus every
per-case failure so regressions are visible, not averaged away.

Usage:
    python scripts/evaluate.py [--cases data/eval_cases.json] [--json]

Exit code is 0 when the harness runs; accuracy is reported, not gated,
because the case set is small and deliberately adversarial.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.orchestrator import Orchestrator
from app.schemas import AnalysisRequest

LABELS = ("phishing", "suspicious", "benign")
FLAGGED = {"phishing", "suspicious"}


def load_cases(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data["cases"] if isinstance(data, dict) else data
    for case in cases:
        if case.get("label") not in LABELS:
            raise ValueError(f"{case.get('id')}: bad label {case.get('label')!r}")
        if not isinstance(case.get("request"), dict):
            raise TypeError(f"{case.get('id')}: request must be an object")
    return cases


def run(cases: list[dict]) -> dict:
    orchestrator = Orchestrator()
    rows = []
    for case in cases:
        request = AnalysisRequest.from_dict(case["request"])
        request.use_llm = False  # deterministic, offline, reproducible
        report = orchestrator.analyse(request)
        rows.append({
            "id": case["id"],
            "category": case.get("category", ""),
            "label": case["label"],
            "predicted": report.verdict.value,
            "score": report.score,
            "correct": report.verdict.value == case["label"],
            "note": case.get("note", ""),
            "evidence": [e.code for e in report.evidence],
        })

    confusion = {label: Counter() for label in LABELS}
    for row in rows:
        confusion[row["label"]][row["predicted"]] += 1

    tp = sum(1 for r in rows if r["label"] in FLAGGED and r["predicted"] in FLAGGED)
    fp = sum(1 for r in rows if r["label"] not in FLAGGED and r["predicted"] in FLAGGED)
    fn = sum(1 for r in rows if r["label"] in FLAGGED and r["predicted"] not in FLAGGED)
    tn = sum(1 for r in rows if r["label"] not in FLAGGED and r["predicted"] not in FLAGGED)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if precision + recall else 0.0)
    accuracy = sum(1 for r in rows if r["correct"]) / len(rows) if rows else 0.0

    by_category: dict[str, dict] = {}
    for row in rows:
        bucket = by_category.setdefault(
            row["category"], {"total": 0, "correct": 0})
        bucket["total"] += 1
        bucket["correct"] += int(row["correct"])

    return {
        "total": len(rows),
        "accuracy": round(accuracy, 4),
        "binary": {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        },
        "confusion": {label: dict(confusion[label]) for label in LABELS},
        "by_category": by_category,
        "failures": [r for r in rows if not r["correct"]],
        "rows": rows,
    }


def print_report(result: dict) -> None:
    print(f"Cases: {result['total']}  (deterministic mode, no LLM, no network)")
    print(f"Exact-label accuracy: {result['accuracy']:.1%}")
    print()
    print("Confusion matrix (rows = label, columns = predicted)")
    header = f"{'':<14}" + "".join(f"{label:>12}" for label in LABELS)
    print(header)
    for label in LABELS:
        row = result["confusion"][label]
        print(f"{label:<14}" + "".join(f"{row.get(p, 0):>12}" for p in LABELS))
    print()
    b = result["binary"]
    print("Binary task: flagged (phishing+suspicious) vs benign")
    print(f"  TP={b['tp']}  FP={b['fp']}  FN={b['fn']}  TN={b['tn']}")
    print(f"  Precision {b['precision']:.3f}   Recall {b['recall']:.3f}"
          f"   F1 {b['f1']:.3f}")
    print()
    print("Per-category exact-label accuracy")
    for category, bucket in sorted(result["by_category"].items()):
        print(f"  {category:<20} {bucket['correct']}/{bucket['total']}")
    print()
    if result["failures"]:
        print(f"Failures ({len(result['failures'])}):")
        for row in result["failures"]:
            print(f"  {row['id']} [{row['category']}] label={row['label']}"
                  f" predicted={row['predicted']} score={row['score']}"
                  f" — {row['note']}")
            print(f"      evidence: {', '.join(row['evidence']) or 'none'}")
    else:
        print("Failures: none")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default = Path(__file__).resolve().parent.parent / "data" / "eval_cases.json"
    parser.add_argument("--cases", type=Path, default=default)
    parser.add_argument("--json", action="store_true",
                        help="emit the full result as JSON")
    args = parser.parse_args()

    result = run(load_cases(args.cases))
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
