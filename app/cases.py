"""Server-side case history (stdlib sqlite3).

Every analysis run through the API is stored as a case so analysts can
revisit, export and trend results. Privacy rule: anything written here is
run through :func:`app.redaction.redact` first, so API keys, passwords,
OTPs, card numbers and email local-parts never land in the database.

The database path comes from ``PHISHGUARD_CASE_DB`` (default
``./phishguard_cases.db``); ``:memory:`` is supported for tests.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .event_model import Channel, Indicators, SecurityEvent
from .redaction import redact
from .threat_graph import ThreatGraph

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    input_kind TEXT NOT NULL,
    request_summary TEXT NOT NULL,
    report TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default'
);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at);
CREATE INDEX IF NOT EXISTS idx_cases_verdict ON cases(verdict);
"""

DEFAULT_ORG = "default"


def _migrate(conn: sqlite3.Connection) -> None:
    """Add org_id to pre-multi-tenancy databases (idempotent)."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
    if cols and "org_id" not in cols:
        conn.execute(
            "ALTER TABLE cases ADD COLUMN org_id TEXT NOT NULL"
            " DEFAULT 'default'")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cases_org ON cases(org_id, id)")


def _redact_value(value: Any) -> Any:
    """Recursively redact every string in a JSON-able structure."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: _redact_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def _input_kind(request_summary: Any) -> str:
    if isinstance(request_summary, dict):
        kind = request_summary.get("input_kind") or request_summary.get("kind")
        if kind:
            return str(kind)
        for key, label in (("url", "url"), ("sender", "email"),
                           ("subject", "email"), ("image_text", "screenshot"),
                           ("text", "message")):
            if request_summary.get(key):
                return label
    return "unknown"


class CaseStore:
    """Thread-safe-enough case store: one connection per call.

    ``:memory:`` keeps a single shared connection (guarded by a lock),
    since per-call connections would each see an empty database.
    """

    def __init__(self, path: str | Path | None = None):
        self.path = str(
            path if path is not None
            else os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db")
        )
        self._lock = threading.Lock()
        self._graph: ThreatGraph | None = None
        self._memory_conn: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:",
                                                check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.executescript(_SCHEMA)
            _migrate(self._memory_conn)
        else:
            parent = Path(self.path).expanduser().parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(_SCHEMA)
                _migrate(conn)

    # -- plumbing ---------------------------------------------------------- #
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _run(self, fn):
        if self._memory_conn is not None:
            with self._lock:
                result = fn(self._memory_conn)
                self._memory_conn.commit()
                return result
        with self._connect() as conn:
            return fn(conn)

    def graph(self) -> ThreatGraph:
        """Threat graph sharing this store's database."""
        if self._graph is None:
            self._graph = ThreatGraph(self.path,
                                      connection=self._memory_conn)
        return self._graph

    def _ingest_graph(self, case_id: int, clean_report: dict) -> None:
        indicators = Indicators(**{
            k: v for k, v in (clean_report.get("indicators") or {}).items()
            if k in Indicators.__dataclass_fields__  # type: ignore[attr-defined]
            and isinstance(v, list)
        })
        try:
            channel = Channel(clean_report.get("channel") or "other")
        except ValueError:
            channel = Channel.OTHER
        event = SecurityEvent(
            channel=channel, indicators=indicators,
            id=str(clean_report.get("event_id") or case_id),
            source_reliability=float(
                clean_report.get("source_reliability", 0.5) or 0.5),
            summary=str(clean_report.get("summary", ""))[:500],
        )
        self.graph().ingest(event, clean_report, case_id=case_id)

    # -- API --------------------------------------------------------------- #
    def save_case(self, report: dict[str, Any],
                  request_summary: Any = None,
                  org_id: str = DEFAULT_ORG) -> int:
        """Store one analysis report (redacted) and return its case id."""
        clean_report = _redact_value(report)
        clean_summary = _redact_value(request_summary)
        created_at = datetime.now(UTC).isoformat()

        def _insert(conn: sqlite3.Connection) -> int:
            cursor = conn.execute(
                "INSERT INTO cases (created_at, verdict, score, action,"
                " summary, input_kind, request_summary, report, org_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    created_at,
                    str(clean_report.get("verdict", "unknown")),
                    int(clean_report.get("score", 0)),
                    str(clean_report.get("recommended_action", "warn")),
                    str(clean_report.get("summary", "")),
                    _input_kind(request_summary),
                    json.dumps(clean_summary, ensure_ascii=False, default=str),
                    json.dumps(clean_report, ensure_ascii=False, default=str),
                    org_id or DEFAULT_ORG,
                ),
            )
            return int(cursor.lastrowid)

        case_id = self._run(_insert)
        try:
            self._ingest_graph(case_id, clean_report)
        except Exception:  # graph must never break saving
            logger.exception("threat-graph ingest failed for case %s", case_id)
        return case_id

    def list_cases(self, limit: int = 50,
                   verdict: str | None = None,
                   org_id: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        clauses, params = [], []
        if verdict:
            clauses.append("verdict = ?"); params.append(verdict)
        if org_id is not None:
            clauses.append("org_id = ?"); params.append(org_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)

        def _select(conn: sqlite3.Connection):
            rows = conn.execute(
                "SELECT id, created_at, verdict, score, action, summary,"
                f" input_kind, org_id FROM cases{where}"
                " ORDER BY id DESC LIMIT ?", params).fetchall()
            return [dict(row) for row in rows]

        return self._run(_select)

    def get_case(self, case_id: int,
                 org_id: str | None = None) -> dict[str, Any] | None:
        def _select(conn: sqlite3.Connection):
            if org_id is None:
                row = conn.execute(
                    "SELECT * FROM cases WHERE id = ?",
                    (int(case_id),)).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM cases WHERE id = ? AND org_id = ?",
                    (int(case_id), org_id)).fetchone()
            if row is None:
                return None
            case = dict(row)
            case["request_summary"] = json.loads(case["request_summary"])
            case["report"] = json.loads(case["report"])
            return case

        return self._run(_select)

    def delete_case(self, case_id: int,
                    org_id: str | None = None) -> bool:
        def _delete(conn: sqlite3.Connection) -> bool:
            if org_id is None:
                cursor = conn.execute(
                    "DELETE FROM cases WHERE id = ?", (int(case_id),))
            else:
                cursor = conn.execute(
                    "DELETE FROM cases WHERE id = ? AND org_id = ?",
                    (int(case_id), org_id))
            return cursor.rowcount > 0

        return self._run(_delete)

    def stats(self, org_id: str | None = None) -> dict[str, Any]:
        since = (datetime.now(UTC) - timedelta(days=7)).isoformat()

        where = " WHERE org_id = ?" if org_id is not None else ""
        org_params = (org_id,) if org_id is not None else ()

        def _aggregate(conn: sqlite3.Connection) -> dict[str, Any]:
            total, avg = conn.execute(
                "SELECT COUNT(*), COALESCE(AVG(score), 0) FROM cases"
                + where, org_params).fetchone()
            by_verdict = {
                row[0]: row[1]
                for row in conn.execute(
                    "SELECT verdict, COUNT(*) FROM cases" + where
                    + " GROUP BY verdict", org_params)
            }
            by_action = {
                row[0]: row[1]
                for row in conn.execute(
                    "SELECT action, COUNT(*) FROM cases" + where
                    + " GROUP BY action", org_params)
            }
            last_7_days = conn.execute(
                "SELECT COUNT(*) FROM cases WHERE created_at >= ?"
                + (" AND org_id = ?" if org_id is not None else ""),
                (since, *org_params)).fetchone()[0]
            return {
                "total": int(total),
                "by_verdict": {
                    **{verdict: int(by_verdict.get(verdict, 0))
                       for verdict in ("phishing", "suspicious", "benign")},
                    **{k: int(v) for k, v in by_verdict.items()
                       if k not in ("phishing", "suspicious", "benign")},
                },
                "by_action": {k: int(v) for k, v in by_action.items()},
                "avg_score": round(float(avg), 1),
                "last_7_days": int(last_7_days),
            }

        return self._run(_aggregate)


# Module-level convenience API over a lazily-created default store.
_default_store: CaseStore | None = None
_default_lock = threading.Lock()


def default_store() -> CaseStore:
    global _default_store
    with _default_lock:
        if _default_store is None:
            _default_store = CaseStore()
        return _default_store


def save_case(report: dict[str, Any], request_summary: Any = None) -> int:
    return default_store().save_case(report, request_summary)


def list_cases(limit: int = 50, verdict: str | None = None) -> list[dict]:
    return default_store().list_cases(limit=limit, verdict=verdict)


def get_case(case_id: int) -> dict[str, Any] | None:
    return default_store().get_case(case_id)


def delete_case(case_id: int) -> bool:
    return default_store().delete_case(case_id)


def stats() -> dict[str, Any]:
    return default_store().stats()
