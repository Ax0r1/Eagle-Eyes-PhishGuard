"""Analyst feedback loop: verified labels on stored cases.

Labels feed an honest precision/recall summary over labelled cases only
(predicted phishing/suspicious = flagged; analyst label phishing =
positive). Small samples are reported with their counts, never dressed
up as population metrics.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .redaction import redact

_SCHEMA = """
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    label TEXT NOT NULL CHECK (label IN ('phishing','benign')),
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_case ON feedback(case_id);
"""


class FeedbackStore:
    def __init__(self, path: str | Path | None = None):
        self.path = str(path if path is not None else os.environ.get(
            "PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
        self._lock = threading.Lock()
        self._memory: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self._memory = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory.row_factory = sqlite3.Row
            self._memory.executescript(_SCHEMA)
        else:
            parent = Path(self.path).expanduser().parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _run(self, fn):
        if self._memory is not None:
            with self._lock:
                result = fn(self._memory)
                self._memory.commit()
                return result
        with self._connect() as conn:
            return fn(conn)

    def add(self, case_id: int, label: str, note: str = "") -> dict:
        if label not in ("phishing", "benign"):
            raise ValueError("label must be 'phishing' or 'benign'")
        created = datetime.now(UTC).isoformat()

        def _insert(conn):
            cur = conn.execute(
                "INSERT INTO feedback (case_id, label, note, created_at)"
                " VALUES (?, ?, ?, ?)",
                (int(case_id), label, redact(note or "")[:2000], created))
            return {"id": int(cur.lastrowid), "case_id": int(case_id),
                    "label": label, "created_at": created}

        return self._run(_insert)

    def summary(self) -> dict[str, Any]:
        """Precision/recall over latest label per case vs stored verdict."""
        def _query(conn):
            try:
                rows = conn.execute(
                    "SELECT f.case_id, f.label, c.verdict FROM feedback f"
                    " JOIN cases c ON c.id = f.case_id"
                    " WHERE f.id = (SELECT MAX(id) FROM feedback"
                    "               WHERE case_id = f.case_id)"
                ).fetchall()
            except sqlite3.OperationalError:
                return []
            return [dict(r) for r in rows]

        rows = self._run(_query)
        tp = fp = fn = tn = 0
        for row in rows:
            flagged = row["verdict"] in ("phishing", "suspicious")
            positive = row["label"] == "phishing"
            if flagged and positive:
                tp += 1
            elif flagged:
                fp += 1
            elif positive:
                fn += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision and recall else None)
        return {
            "labelled_cases": len(rows),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4) if precision is not None else None,
            "recall": round(recall, 4) if recall is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
            "note": "Computed over analyst-labelled cases only; "
                    "not a population accuracy claim.",
        }
