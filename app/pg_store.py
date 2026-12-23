"""Optional PostgreSQL + pgvector store (v5).

The default deployment stays SQLite (cases, threat graph, TI layer).
When ``PHISHGUARD_DATABASE_URL`` points at PostgreSQL and the optional
``psycopg`` driver is installed (``pip install 'eagle-eyes-phishguard[pg]'``),
this adapter provides the same graph/campaign operations against the
schema in ``migrations/001_postgres.sql``, including pgvector
similarity search over case/node embeddings.

Honesty contract: :meth:`PgStore.status` reports exactly what is
missing (DSN, driver, connection, pgvector) instead of pretending.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

try:  # optional dependency, guarded
    import psycopg  # type: ignore
except Exception:  # noqa: BLE001
    psycopg = None  # type: ignore

MIGRATION = Path(__file__).resolve().parent.parent / "migrations" / "001_postgres.sql"
EMBEDDING_DIM = 384


class PgStore:
    def __init__(self, dsn: str = ""):
        self.dsn = dsn or os.environ.get("PHISHGUARD_DATABASE_URL", "")

    @property
    def driver_available(self) -> bool:
        return psycopg is not None

    @property
    def configured(self) -> bool:
        return bool(self.dsn) and self.driver_available

    def status(self) -> dict[str, Any]:
        base = {"name": "postgresql_pgvector",
                "dsn_configured": bool(self.dsn),
                "driver_installed": self.driver_available,
                "configured": self.configured,
                "env": ["PHISHGUARD_DATABASE_URL"],
                "migration": str(MIGRATION),
                "fallback": "sqlite (cases + threat graph + TI layer)"}
        if not self.dsn:
            base["detail"] = "PHISHGUARD_DATABASE_URL is not set; using SQLite"
            return base
        if not self.driver_available:
            base["detail"] = "psycopg driver not installed; using SQLite"
            return base
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_extension WHERE extname='vector'")
                base["pgvector_installed"] = cur.fetchone() is not None
                cur.execute("SELECT COUNT(*) FROM graph_nodes")
                base["graph_nodes"] = cur.fetchone()[0]
            base["connected"] = True
        except Exception as exc:  # noqa: BLE001
            base["connected"] = False
            base["detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return base

    def _connect(self):
        if not self.configured:
            raise RuntimeError("PostgreSQL not configured (DSN/driver missing)")
        return psycopg.connect(self.dsn)

    def apply_migration(self) -> dict:
        if not self.configured:
            return {"status": "unconfigured", **self.status()}
        sql = MIGRATION.read_text(encoding="utf-8")
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(sql)
            conn.commit()
        return {"status": "ok", "migration": MIGRATION.name}

    # -- graph operations (mirror app.threat_graph semantics) ---------- #
    def upsert_node(self, node_type: str, value: str,
                    metadata: dict | None = None,
                    embedding: list[float] | None = None) -> str:
        node_id = f"{node_type}:{value}"
        emb = self._vector_literal(embedding) if embedding else None
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO graph_nodes (id,type,value,metadata,embedding)"
                " VALUES (%s,%s,%s,%s,%s::vector)"
                " ON CONFLICT (id) DO UPDATE SET last_seen=now(),"
                " seen_count=graph_nodes.seen_count+1,"
                " embedding=COALESCE(EXCLUDED.embedding, graph_nodes.embedding)",
                (node_id, node_type, value, json.dumps(metadata or {}), emb))
            conn.commit()
        return node_id

    def add_edge(self, source_id: str, target_id: str, relation: str,
                 confidence: float = 0.8, provenance: str = "",
                 case_id: int | None = None) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO graph_edges"
                " (source_id,target_id,relation,confidence,provenance,case_id)"
                " VALUES (%s,%s,%s,%s,%s,%s)",
                (source_id, target_id, relation, confidence, provenance,
                 case_id))
            conn.commit()

    def campaigns(self, window_days: int = 30, min_shared: int = 1) -> list[dict]:
        """Case pairs sharing strong indicators (campaign_case_pairs view).

        Shared indicators are correlation evidence, not proof of a
        shared attacker — same caveat as the SQLite graph.
        """
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT case_a, case_b, shared_type, shared_value,"
                " shared_indicators FROM campaign_case_pairs"
                " WHERE shared_indicators >= %s"
                " ORDER BY shared_indicators DESC LIMIT 200", (min_shared,))
            rows = cur.fetchall()
        return [{"case_a": r[0], "case_b": r[1], "shared_type": r[2],
                 "shared_value": r[3], "shared_indicators": r[4],
                 "note": "shared indicator != shared actor"} for r in rows]

    def similar_nodes(self, embedding: list[float], limit: int = 10) -> list[dict]:
        """pgvector cosine nearest neighbours over node embeddings."""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, type, value,"
                " 1 - (embedding <=> %s::vector) AS similarity"
                " FROM graph_nodes WHERE embedding IS NOT NULL"
                " ORDER BY embedding <=> %s::vector LIMIT %s",
                (self._vector_literal(embedding),
                 self._vector_literal(embedding), int(limit)))
            rows = cur.fetchall()
        return [{"id": r[0], "type": r[1], "value": r[2],
                 "similarity": float(r[3])} for r in rows]

    @staticmethod
    def _vector_literal(embedding: list[float]) -> str:
        if len(embedding) != EMBEDDING_DIM:
            raise ValueError(
                f"embedding must be {EMBEDDING_DIM} dims, got {len(embedding)}")
        return "[" + ",".join(f"{float(x):.6f}" for x in embedding) + "]"
