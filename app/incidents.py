"""SOC incident management (stdlib sqlite3).

Incidents group related cases into an analyst workflow: status
transitions are validated, every change appends an immutable timeline
event, and each incident carries an owner, severity, SLA due time and
an organisation id for tenant isolation. All free text is redacted
before storage, matching the case store privacy rule.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .redaction import redact

STATUSES = ("new", "triaged", "investigating", "contained",
            "resolved", "closed")
# Forward workflow; reopening a resolved/closed incident is allowed
# back to investigating so late evidence is never lost.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("triaged", "investigating", "closed"),
    "triaged": ("investigating", "contained", "closed"),
    "investigating": ("contained", "resolved", "triaged"),
    "contained": ("resolved", "investigating"),
    "resolved": ("closed", "investigating"),
    "closed": ("investigating",),
}
SEVERITIES = ("low", "guarded", "medium", "high", "critical")
# Hours to resolve by severity (SLA clock starts at creation).
SLA_HOURS = {"critical": 4, "high": 24, "medium": 72,
             "guarded": 168, "low": 336}
DEFAULT_ORG = "default"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    severity TEXT NOT NULL DEFAULT 'medium',
    assignee TEXT,
    case_ids TEXT NOT NULL DEFAULT '[]',
    escalated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sla_due_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_org ON incidents(org_id, status);
CREATE TABLE IF NOT EXISTS incident_timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident
    ON incident_timeline(incident_id, id);
"""


def _now() -> datetime:
    return datetime.now(UTC)


def _clean(text: Any, limit: int = 2000) -> str:
    return redact(str(text or ""))[:limit]


class IncidentStore:
    """SQLite incident store; ``:memory:`` supported for tests."""

    def __init__(self, path: str | Path | None = None):
        self.path = str(
            path if path is not None
            else os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if self.path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:",
                                                check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.executescript(_SCHEMA)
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
        if self._memory_conn is not None:
            with self._lock:
                result = fn(self._memory_conn)
                self._memory_conn.commit()
                return result
        with self._connect() as conn:
            return fn(conn)

    # -- helpers ------------------------------------------------------- #
    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["case_ids"] = json.loads(item["case_ids"] or "[]")
        item["escalated"] = bool(item["escalated"])
        item["sla_breached"] = (
            item["status"] not in ("resolved", "closed")
            and item["sla_due_at"] < _now().isoformat())
        return item

    def _timeline(self, conn, incident_id: int, org_id: str,
                  actor: str, event_type: str, detail: str) -> None:
        conn.execute(
            "INSERT INTO incident_timeline"
            " (incident_id, org_id, ts, actor, event_type, detail)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, org_id, _now().isoformat(),
             _clean(actor, 120) or "system", event_type, _clean(detail)))

    def _get(self, conn, incident_id: int,
             org_id: str) -> dict[str, Any] | None:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ? AND org_id = ?",
            (int(incident_id), org_id)).fetchone()
        return self._row(row) if row else None

    # -- CRUD ---------------------------------------------------------- #
    def create(self, title: str, description: str = "",
               severity: str = "medium", assignee: str | None = None,
               case_ids: list[int] | None = None,
               org_id: str = DEFAULT_ORG,
               actor: str = "system") -> dict[str, Any]:
        severity = severity.lower()
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if not str(title).strip():
            raise ValueError("title is required")
        created = _now()
        due = created + timedelta(hours=SLA_HOURS[severity])

        def _insert(conn):
            cur = conn.execute(
                "INSERT INTO incidents (org_id, title, description, status,"
                " severity, assignee, case_ids, created_at, updated_at,"
                " sla_due_at) VALUES (?, ?, ?, 'new', ?, ?, ?, ?, ?, ?)",
                (org_id, _clean(title, 300), _clean(description), severity,
                 _clean(assignee, 120) or None,
                 json.dumps([int(c) for c in (case_ids or [])]),
                 created.isoformat(), created.isoformat(), due.isoformat()))
            iid = int(cur.lastrowid)
            self._timeline(conn, iid, org_id, actor, "created",
                           f"severity={severity} sla_due={due.isoformat()}")
            return self._get(conn, iid, org_id)

        return self._run(_insert)

    def get(self, incident_id: int,
            org_id: str = DEFAULT_ORG) -> dict[str, Any] | None:
        return self._run(lambda c: self._get(c, incident_id, org_id))

    def list(self, org_id: str = DEFAULT_ORG, status: str | None = None,
             severity: str | None = None, assignee: str | None = None,
             query: str | None = None, limit: int = 100) -> list[dict]:
        clauses, params = ["org_id = ?"], [org_id]
        if status:
            clauses.append("status = ?"); params.append(status)
        if severity:
            clauses.append("severity = ?"); params.append(severity.lower())
        if assignee:
            clauses.append("assignee = ?"); params.append(assignee)
        if query:
            clauses.append("(title LIKE ? OR description LIKE ?)")
            params += [f"%{query}%", f"%{query}%"]
        params.append(max(1, min(int(limit), 500)))
        sql = ("SELECT * FROM incidents WHERE " + " AND ".join(clauses)
               + " ORDER BY escalated DESC, id DESC LIMIT ?")
        return self._run(
            lambda c: [self._row(r) for r in c.execute(sql, params)])

    def update(self, incident_id: int, org_id: str = DEFAULT_ORG,
               actor: str = "system", **fields: Any) -> dict[str, Any] | None:
        """Assign / re-severity / retitle / link cases. Status via transition()."""
        allowed = {"title", "description", "severity", "assignee", "case_ids"}
        changes = {k: v for k, v in fields.items() if k in allowed}
        if "severity" in changes and str(changes["severity"]).lower() not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")

        def _update(conn):
            current = self._get(conn, incident_id, org_id)
            if current is None:
                return None
            for key, value in changes.items():
                if key == "case_ids":
                    value = json.dumps([int(c) for c in (value or [])])
                elif key == "severity":
                    value = str(value).lower()
                elif isinstance(value, str):
                    value = _clean(value, 300 if key == "title" else 2000)
                conn.execute(
                    f"UPDATE incidents SET {key} = ?, updated_at = ?"
                    " WHERE id = ? AND org_id = ?",
                    (value, _now().isoformat(), incident_id, org_id))
                self._timeline(conn, incident_id, org_id, actor,
                               "updated", f"{key} changed")
            return self._get(conn, incident_id, org_id)

        return self._run(_update)

    def transition(self, incident_id: int, new_status: str,
                   org_id: str = DEFAULT_ORG, actor: str = "system",
                   note: str = "") -> dict[str, Any] | None:
        new_status = new_status.lower()
        if new_status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")

        def _move(conn):
            current = self._get(conn, incident_id, org_id)
            if current is None:
                return None
            if new_status not in TRANSITIONS[current["status"]]:
                raise ValueError(
                    f"invalid transition {current['status']} -> {new_status}")
            resolved = (_now().isoformat()
                        if new_status in ("resolved", "closed") else None)
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ?,"
                " resolved_at = COALESCE(?, resolved_at)"
                " WHERE id = ? AND org_id = ?",
                (new_status, _now().isoformat(), resolved,
                 incident_id, org_id))
            self._timeline(conn, incident_id, org_id, actor, "status",
                           f"{current['status']} -> {new_status}"
                           + (f": {note}" if note else ""))
            return self._get(conn, incident_id, org_id)

        return self._run(_move)

    def escalate(self, incident_id: int, org_id: str = DEFAULT_ORG,
                 actor: str = "system", note: str = "") -> dict | None:
        def _esc(conn):
            current = self._get(conn, incident_id, org_id)
            if current is None:
                return None
            idx = SEVERITIES.index(current["severity"])
            severity = SEVERITIES[min(idx + 1, len(SEVERITIES) - 1)]
            conn.execute(
                "UPDATE incidents SET escalated = 1, severity = ?,"
                " updated_at = ? WHERE id = ? AND org_id = ?",
                (severity, _now().isoformat(), incident_id, org_id))
            self._timeline(conn, incident_id, org_id, actor, "escalated",
                           f"severity -> {severity}"
                           + (f": {note}" if note else ""))
            return self._get(conn, incident_id, org_id)

        return self._run(_esc)

    def add_timeline(self, incident_id: int, event_type: str, detail: str,
                     org_id: str = DEFAULT_ORG,
                     actor: str = "system") -> dict | None:
        """Append an evidence/note event. Timeline rows are never edited."""
        def _add(conn):
            if self._get(conn, incident_id, org_id) is None:
                return None
            self._timeline(conn, incident_id, org_id, actor,
                           _clean(event_type, 60) or "note", detail)
            conn.execute(
                "UPDATE incidents SET updated_at = ? WHERE id = ?",
                (_now().isoformat(), incident_id))
            return self._get(conn, incident_id, org_id)

        return self._run(_add)

    def timeline(self, incident_id: int,
                 org_id: str = DEFAULT_ORG) -> list[dict] | None:
        def _list(conn):
            if self._get(conn, incident_id, org_id) is None:
                return None
            rows = conn.execute(
                "SELECT id, ts, actor, event_type, detail"
                " FROM incident_timeline"
                " WHERE incident_id = ? AND org_id = ? ORDER BY id",
                (incident_id, org_id)).fetchall()
            return [dict(r) for r in rows]

        return self._run(_list)

    def delete(self, incident_id: int, org_id: str = DEFAULT_ORG) -> bool:
        def _delete(conn):
            cur = conn.execute(
                "DELETE FROM incidents WHERE id = ? AND org_id = ?",
                (incident_id, org_id))
            if cur.rowcount:
                conn.execute(
                    "DELETE FROM incident_timeline WHERE incident_id = ?",
                    (incident_id,))
            return cur.rowcount > 0

        return self._run(_delete)

    def stats(self, org_id: str = DEFAULT_ORG) -> dict[str, Any]:
        def _agg(conn):
            by_status = {r[0]: r[1] for r in conn.execute(
                "SELECT status, COUNT(*) FROM incidents"
                " WHERE org_id = ? GROUP BY status", (org_id,))}
            breached = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE org_id = ?"
                " AND status NOT IN ('resolved','closed')"
                " AND sla_due_at < ?",
                (org_id, _now().isoformat())).fetchone()[0]
            return {"org_id": org_id,
                    "by_status": {s: int(by_status.get(s, 0)) for s in STATUSES},
                    "open": sum(v for k, v in by_status.items()
                                if k not in ("resolved", "closed")),
                    "sla_breached": int(breached)}

        return self._run(_agg)
