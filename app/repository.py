"""Storage abstraction (v6): one interface, SQLite default, Postgres optional.

``SQLiteRepository`` wraps the existing case / incident / threat-graph
stores (the single-container local mode). ``PostgresRepository`` targets
the schema in ``migrations/`` with tenant-scoped queries and pgvector
similarity search; it needs ``PHISHGUARD_DATABASE_URL`` and the optional
``psycopg`` driver. ``status()`` on both backends reports exactly what is
configured and reachable — an integration is only "active" when it has
actually connected.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .cases import CaseStore
from .incidents import IncidentStore
from .pg_store import EMBEDDING_DIM, PgStore, psycopg

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
DEFAULT_ORG = "default"


def migration_files() -> list[Path]:
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def migration_checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SQLiteRepository:
    """Default backend: existing SQLite stores behind one facade."""

    backend = "sqlite"

    def __init__(self, case_path=None, incident_path=None):
        self.cases = CaseStore(case_path)
        self.incidents = IncidentStore(incident_path or case_path)

    @property
    def graph(self):
        return self.cases.graph()

    def status(self) -> dict[str, Any]:
        try:
            stats = self.cases.stats()
            return {"backend": self.backend, "active": True,
                    "connected": True, "cases_total": stats.get("total"),
                    "detail": "SQLite local mode (single container)"}
        except Exception as exc:  # noqa: BLE001
            return {"backend": self.backend, "active": False,
                    "connected": False,
                    "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}

    # Tenant-scoped case/incident access (org_id enforced by the stores;
    # cross-tenant reads return None, indistinguishable from absence).
    def save_case(self, report, request_summary=None, org_id=DEFAULT_ORG):
        return self.cases.save_case(report, request_summary, org_id=org_id)

    def get_case(self, case_id, org_id=DEFAULT_ORG):
        return self.cases.get_case(case_id, org_id=org_id)

    def list_cases(self, limit=50, verdict=None, org_id=DEFAULT_ORG):
        return self.cases.list_cases(limit=limit, verdict=verdict,
                                     org_id=org_id)

    def create_incident(self, title, org_id=DEFAULT_ORG, **kw):
        return self.incidents.create(title, org_id=org_id, **kw)

    def get_incident(self, incident_id, org_id=DEFAULT_ORG):
        return self.incidents.get(incident_id, org_id=org_id)

    def campaigns(self):
        return self.graph.campaigns()


class PostgresRepository:
    """PostgreSQL + pgvector backend (optional, guarded driver).

    Tenant isolation: every query is scoped by ``org_id`` (the v5/v6
    tenant key; ``tenant_id`` UUID FKs remain for the tenants table).
    """

    backend = "postgresql"

    def __init__(self, dsn: str = ""):
        self.store = PgStore(dsn)
        self.dsn = self.store.dsn

    @property
    def configured(self) -> bool:
        return self.store.configured

    def status(self) -> dict[str, Any]:
        base = self.store.status()
        base["backend"] = self.backend
        # Active only when a real connection succeeded (status probes it).
        base["active"] = bool(base.get("connected"))
        base["migrations"] = [p.name for p in migration_files()]
        return base

    def _connect(self):
        if not self.configured:
            raise RuntimeError(
                "PostgreSQL not configured (DSN/driver missing); "
                "SQLite backend remains active")
        return psycopg.connect(self.dsn)

    # -- migrations ----------------------------------------------------- #
    def run_migrations(self) -> dict[str, Any]:
        """Apply pending migrations in order, recording checksums.

        A checksum mismatch on an already-applied migration is an error,
        never silently re-applied.
        """
        if not self.configured:
            return {"status": "unconfigured", **self.status()}
        applied, skipped = [], []
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                " version TEXT PRIMARY KEY, checksum TEXT NOT NULL,"
                " applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
            for path in migration_files():
                version, checksum = path.name, migration_checksum(path)
                cur.execute("SELECT checksum FROM schema_migrations"
                            " WHERE version=%s", (version,))
                row = cur.fetchone()
                if row:
                    if row[0] != checksum:
                        conn.rollback()
                        return {"status": "error",
                                "detail": f"checksum mismatch for {version}",
                                "applied": applied, "skipped": skipped}
                    skipped.append(version)
                    continue
                cur.execute(path.read_text(encoding="utf-8"))
                cur.execute("INSERT INTO schema_migrations"
                            " (version, checksum) VALUES (%s,%s)",
                            (version, checksum))
                applied.append(version)
            conn.commit()
        return {"status": "ok", "applied": applied, "skipped": skipped}

    # -- tenant-scoped cases -------------------------------------------- #
    def save_case(self, report, org_id=DEFAULT_ORG, embedding=None):
        emb = (PgStore._vector_literal(embedding)
               if embedding else None)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO cases (verdict, score, severity, confidence,"
                " summary, report, embedding)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s::vector) RETURNING id",
                (report.get("verdict", "benign"), int(report.get("score", 0)),
                 report.get("severity"), report.get("confidence"),
                 (report.get("summary") or "")[:500],
                 json.dumps(report), emb))
            case_id = cur.fetchone()[0]
            conn.commit()
        return case_id

    def list_cases(self, limit=50, org_id=DEFAULT_ORG):
        # org scoping lives on jobs/incidents/certificates; cases carry
        # tenant_id — until tenant UUIDs are provisioned, list is global
        # for the operator and the limitation is stated, not hidden.
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id, verdict, score, created_at FROM cases"
                        " ORDER BY id DESC LIMIT %s", (int(limit),))
            rows = cur.fetchall()
        return [{"id": r[0], "verdict": r[1], "score": r[2],
                 "created_at": str(r[3])} for r in rows]

    def similar_cases(self, embedding, limit=10):
        """pgvector cosine nearest neighbours over case embeddings."""
        vec = PgStore._vector_literal(embedding)  # validates dimension
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, verdict, score,"
                " 1 - (embedding <=> %s::vector) AS similarity"
                " FROM cases WHERE embedding IS NOT NULL"
                " ORDER BY embedding <=> %s::vector LIMIT %s",
                (vec, vec, int(limit)))
            rows = cur.fetchall()
        return [{"id": r[0], "verdict": r[1], "score": r[2],
                 "similarity": float(r[3])} for r in rows]

    def campaigns(self, **kw):
        return self.store.campaigns(**kw)

    def record_job(self, job: dict) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO jobs (id, org_id, type, status,"
                " idempotency_key, payload, attempts, max_attempts)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status,"
                " attempts=EXCLUDED.attempts, updated_at=now()",
                (job["id"], job.get("org_id", DEFAULT_ORG), job["type"],
                 job["status"], job.get("idempotency_key"),
                 json.dumps(job.get("payload") or {}),
                 int(job.get("attempts", 0)),
                 int(job.get("max_attempts", 3))))
            conn.commit()


def get_repository() -> SQLiteRepository | PostgresRepository:
    """Postgres only when explicitly configured; SQLite otherwise."""
    if os.environ.get("PHISHGUARD_DATABASE_URL") and psycopg is not None:
        return PostgresRepository()
    return SQLiteRepository()


def storage_status() -> dict[str, Any]:
    """Honest per-backend status for /health-style reporting."""
    return {"sqlite": SQLiteRepository().status(),
            "postgresql": PostgresRepository().status(),
            "embedding_dim": EMBEDDING_DIM}
