"""Threat graph + campaign correlation (v4).

Nodes are indicators (url, domain, ip, email, phone, hash, brand,
qr_payload, case, campaign); edges are observed relationships with
confidence and provenance. Storage is SQLite (stdlib) at the same path
family as the case store, or ``:memory:`` for tests / ephemeral use.

Honesty rule: a shared indicator links events for investigation; it is
never, by itself, proof of a shared attacker. Every campaign carries
that note explicitly.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .event_model import SecurityEvent
from .redaction import redact

SHARED_INDICATOR_NOTE = (
    "Shared indicators link events for investigation only; they do not "
    "prove a shared attacker or campaign operator."
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_nodes_type ON graph_nodes(type);
CREATE TABLE IF NOT EXISTS graph_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    provenance TEXT NOT NULL DEFAULT '',
    case_id INTEGER,
    created_at TEXT NOT NULL,
    UNIQUE(source_id, target_id, relation, case_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_source ON graph_edges(source_id);
CREATE INDEX IF NOT EXISTS idx_edges_target ON graph_edges(target_id);
CREATE INDEX IF NOT EXISTS idx_edges_case ON graph_edges(case_id);
"""

# Indicator kinds that can link two cases into a candidate campaign.
_LINK_TYPES = ("domain", "ip", "phone", "hash", "email", "url")


def node_id(node_type: str, value: str) -> str:
    return f"{node_type}:{value.strip().lower()}"


class ThreatGraph:
    """SQLite-backed graph store; ``:memory:`` keeps one connection."""

    def __init__(self, path: str | Path | None = None,
                 connection: sqlite3.Connection | None = None):
        self.path = str(
            path if path is not None
            else os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
        self._lock = threading.Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if connection is not None:
            self._memory_conn = connection
            self._memory_conn.executescript(_SCHEMA)
        elif self.path == ":memory:":
            self._memory_conn = self._new_conn(":memory:")
            self._memory_conn.executescript(_SCHEMA)
        else:
            parent = Path(self.path).expanduser().parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(_SCHEMA)

    def _new_conn(self, path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(path, timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _connect(self) -> sqlite3.Connection:
        conn = self._new_conn(self.path)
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

    # -- ingest ------------------------------------------------------------ #
    def _upsert_node(self, conn, node_type: str, value: str, when: str,
                     metadata: dict | None = None) -> str:
        nid = node_id(node_type, value)
        conn.execute(
            "INSERT INTO graph_nodes (id, type, value, first_seen, last_seen,"
            " seen_count, metadata) VALUES (?, ?, ?, ?, ?, 1, ?)"
            " ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen,"
            " seen_count = seen_count + 1",
            (nid, node_type, redact(value.strip().lower()), when, when,
             json.dumps(metadata or {}, ensure_ascii=False)),
        )
        return nid

    def _add_edge(self, conn, source: str, target: str, relation: str,
                  confidence: float, provenance: str,
                  case_id: int | None, when: str) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO graph_edges (source_id, target_id,"
            " relation, confidence, provenance, case_id, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (source, target, relation, max(0.0, min(1.0, confidence)),
             provenance, case_id, when),
        )

    def ingest(self, event: SecurityEvent, report: dict[str, Any] | None = None,
               case_id: int | None = None) -> dict[str, Any]:
        """Ingest one event (+ its analysis report) into the graph."""
        when = event.timestamp or datetime.now(UTC).isoformat()
        report = report or {}
        verdict = str(report.get("verdict", "unknown"))
        score = int(report.get("score", 0) or 0)
        confidence = float(report.get("confidence", 0.5) or 0.5)
        ind = event.indicators
        typed_values: list[tuple[str, str, str]] = (
            [("url", v, "contains_url") for v in ind.urls]
            + [("domain", v, "contains_domain") for v in ind.domains]
            + [("ip", v, "contains_ip") for v in ind.ips]
            + [("email", v, "contains_email") for v in ind.emails]
            + [("phone", v, "contains_phone") for v in ind.phones]
            + [("hash", v, "contains_hash") for v in ind.hashes]
            + [("brand", v, "claims_brand") for v in ind.brands]
            + [("qr_payload", v[:300], "contains_qr_payload")
               for v in ind.qr_payloads]
        )
        patterns = sorted({
            str(e.get("code")) for e in report.get("evidence", [])
            if isinstance(e, dict) and e.get("code")
        })

        def _write(conn: sqlite3.Connection) -> dict[str, Any]:
            anchor_type = "case" if case_id is not None else "event"
            anchor_value = str(case_id) if case_id is not None else event.id
            anchor = self._upsert_node(
                conn, anchor_type, anchor_value, when,
                {"channel": event.channel.value, "verdict": verdict,
                 "score": score, "event_id": event.id})
            node_ids = [anchor]
            for node_type, value, relation in typed_values:
                nid = self._upsert_node(conn, node_type, value, when)
                node_ids.append(nid)
                self._add_edge(conn, anchor, nid, relation, confidence,
                               f"event:{event.id}", case_id, when)
            for code in patterns:
                nid = self._upsert_node(conn, "pattern", code, when)
                node_ids.append(nid)
                self._add_edge(conn, anchor, nid, "matches_pattern",
                               confidence, f"event:{event.id}", case_id, when)
            # URL -> domain resolution edges (observed, not inferred actor).
            for url in ind.urls:
                from urllib.parse import urlparse

                host = (urlparse(url).hostname or "").lower()
                if host:
                    for domain in ind.domains:
                        if host == domain or host.endswith("." + domain):
                            self._add_edge(
                                conn, node_id("url", url),
                                node_id("domain", domain), "resolves_to",
                                0.95, f"event:{event.id}", case_id, when)
            return {"anchor": anchor, "nodes": sorted(set(node_ids)),
                    "patterns": patterns}

        return self._run(_write)

    # -- queries ----------------------------------------------------------- #
    def export(self, limit: int = 500) -> dict[str, Any]:
        limit = max(1, min(int(limit), 5000))

        def _read(conn: sqlite3.Connection) -> dict[str, Any]:
            nodes = [dict(r) for r in conn.execute(
                "SELECT * FROM graph_nodes ORDER BY last_seen DESC LIMIT ?",
                (limit,))]
            for node in nodes:
                node["metadata"] = json.loads(node.get("metadata") or "{}")
            ids = {n["id"] for n in nodes}
            edges = [dict(r) for r in conn.execute(
                "SELECT source_id, target_id, relation, confidence,"
                " provenance, case_id, created_at FROM graph_edges"
                " ORDER BY id DESC LIMIT ?", (limit * 4,))]
            edges = [e for e in edges
                     if e["source_id"] in ids and e["target_id"] in ids]
            return {"nodes": nodes, "edges": edges,
                    "note": SHARED_INDICATOR_NOTE}

        return self._run(_read)

    def neighbours(self, node_type: str, value: str,
                   limit: int = 100) -> dict[str, Any]:
        nid = node_id(node_type, value)

        def _read(conn: sqlite3.Connection) -> dict[str, Any]:
            rows = conn.execute(
                "SELECT * FROM graph_edges WHERE source_id = ?"
                " OR target_id = ? ORDER BY id DESC LIMIT ?",
                (nid, nid, max(1, min(int(limit), 1000)))).fetchall()
            edges = [dict(r) for r in rows]
            related = sorted({e["source_id"] for e in edges}
                             | {e["target_id"] for e in edges} - {nid})
            return {"node": nid, "related": related, "edges": edges,
                    "note": SHARED_INDICATOR_NOTE}

        return self._run(_read)

    def campaigns(self, window_days: int = 30,
                  min_cases: int = 2) -> list[dict[str, Any]]:
        """Cluster cases sharing strong indicators within a time window.

        Union-find over cases linked by a shared domain/IP/phone/hash/
        email/URL, or by brand+pattern together. Clusters are candidate
        campaigns for analyst review — see SHARED_INDICATOR_NOTE.
        """
        since = (datetime.now(UTC)
                 - timedelta(days=max(1, int(window_days)))).isoformat()

        def _read(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                "SELECT e.case_id, e.target_id, n.type, n.value,"
                " e.created_at FROM graph_edges e"
                " JOIN graph_nodes n ON n.id = e.target_id"
                " WHERE e.case_id IS NOT NULL AND e.created_at >= ?",
                (since,)).fetchall()
            by_indicator: dict[str, set[int]] = defaultdict(set)
            case_indicators: dict[int, set[str]] = defaultdict(set)
            case_brand_pattern: dict[int, set[str]] = defaultdict(set)
            for row in rows:
                case_id, ntype, value = row["case_id"], row["type"], row["value"]
                if ntype in _LINK_TYPES:
                    key = f"{ntype}:{value}"
                    by_indicator[key].add(case_id)
                    case_indicators[case_id].add(key)
                elif ntype in ("brand", "pattern"):
                    case_brand_pattern[case_id].add(f"{ntype}:{value}")
            # brand+pattern co-occurrence as a weaker link key
            combo: dict[str, set[int]] = defaultdict(set)
            for case_id, tags in case_brand_pattern.items():
                brands = [t for t in tags if t.startswith("brand:")]
                patterns = [t for t in tags if t.startswith("pattern:")]
                for brand in brands:
                    for pattern in patterns:
                        combo[f"{brand}+{pattern}"].add(case_id)

            parent: dict[int, int] = {}

            def find(x: int) -> int:
                parent.setdefault(x, x)
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            def union(a: int, b: int) -> None:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[rb] = ra

            link_keys: dict[int, set[str]] = defaultdict(set)
            for key, cases in {**by_indicator, **combo}.items():
                if len(cases) < 2:
                    continue
                ordered = sorted(cases)
                for other in ordered[1:]:
                    union(ordered[0], other)
                for case_id in cases:
                    link_keys[case_id].add(key)

            clusters: dict[int, list[int]] = defaultdict(list)
            for case_id in list(parent):
                clusters[find(case_id)].append(case_id)

            campaigns = []
            for members in clusters.values():
                if len(members) < max(2, int(min_cases)):
                    continue
                members.sort()
                shared = sorted(set().union(
                    *(link_keys[m] for m in members))) if members else []
                campaigns.append({
                    "id": f"campaign-{members[0]}-{members[-1]}",
                    "case_ids": members,
                    "case_count": len(members),
                    "shared_indicators": shared,
                    "window_days": int(window_days),
                    "note": SHARED_INDICATOR_NOTE,
                })
            campaigns.sort(key=lambda c: -c["case_count"])
            return campaigns

        return self._run(_read)
