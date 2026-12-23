"""v6 infrastructure: repository, jobs (fake Redis), compose, docs truth."""
import pathlib

from app import jobs as jobs_mod
from app.jobs import InProcessQueue, RedisQueue, process_one, run_worker
from app.repository import (PostgresRepository, SQLiteRepository,
                            migration_checksum, migration_files)

ROOT = pathlib.Path(__file__).resolve().parent.parent


class FakeRedis:
    """Minimal in-memory stand-in for the redis-py calls jobs.py uses."""
    def __init__(self):
        self.lists, self.hashes, self.kv = {}, {}, {}

    def ping(self):
        return True

    def lpush(self, key, value):
        self.lists.setdefault(key, []).insert(0, value)
        return len(self.lists[key])

    def brpop(self, key, timeout=0):
        lst = self.lists.get(key) or []
        return (key, lst.pop()) if lst else None

    def llen(self, key):
        return len(self.lists.get(key) or [])

    def lrange(self, key, start, end):
        return list(self.lists.get(key) or [])

    def hset(self, key, mapping):
        self.hashes.setdefault(key, {}).update(mapping)

    def hget(self, key, field):
        return (self.hashes.get(key) or {}).get(field)

    def get(self, key):
        return self.kv.get(key)

    def set(self, key, value, nx=False):
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True


def test_sqlite_repository_tenant_isolation(tmp_path):
    repo = SQLiteRepository(tmp_path / "c.db", tmp_path / "i.db")
    assert repo.status()["active"] is True
    cid = repo.save_case({"verdict": "phishing", "score": 90,
                          "summary": "x"}, org_id="org-a")
    assert repo.get_case(cid, org_id="org-a")["id"] == cid
    assert repo.get_case(cid, org_id="org-b") is None
    inc = repo.create_incident("triage me", org_id="org-a")
    assert repo.get_incident(inc["id"], org_id="org-b") is None


def test_postgres_status_honest_unconfigured(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_DATABASE_URL", raising=False)
    st = PostgresRepository("").status()
    assert st["active"] is False and st["backend"] == "postgresql"
    assert PostgresRepository("").run_migrations()["status"] == "unconfigured"


def test_migrations_present_with_checksums():
    names = [p.name for p in migration_files()]
    assert names == ["001_postgres.sql", "002_v6.sql"]
    sql = (ROOT / "migrations" / "002_v6.sql").read_text()
    for table in ("jobs", "certificates", "visual_refs", "eval_runs",
                  "schema_migrations"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert len(migration_checksum(migration_files()[0])) == 64


def test_inprocess_queue_idempotency_and_worker():
    q = InProcessQueue()
    a = q.enqueue("analyse", {"url": "https://x.example"},
                  idempotency_key="k1")
    b = q.enqueue("analyse", {"url": "https://x.example"},
                  idempotency_key="k1")
    assert a["id"] == b["id"] and q.status()["queued"] == 1
    done = run_worker({"analyse": lambda p, j: {"ok": p["url"]}},
                      job_queue=q, once=True)
    assert done == 1
    assert q.get(a["id"])["status"] == "succeeded"
    assert q.get(a["id"], org_id="other") is None


def test_retry_then_dead_letter():
    q = InProcessQueue()
    job = q.enqueue("report", {}, max_attempts=2)

    def boom(payload, j):
        raise RuntimeError("nope")

    process_one(q, {"report": boom})
    assert q.get(job["id"])["status"] == "queued"  # requeued for retry
    process_one(q, {"report": boom})
    assert q.get(job["id"])["status"] == "dead"
    assert q.dead()[0]["attempts"] == 2


def test_redis_queue_with_fake_client():
    q = RedisQueue(client=FakeRedis())
    assert q.status()["active"] is True  # ping succeeded on fake
    job = q.enqueue("feed_ingest", {"text": "x"}, idempotency_key="f1")
    again = q.enqueue("feed_ingest", {"text": "x"}, idempotency_key="f1")
    assert again["id"] == job["id"]
    done = run_worker({"feed_ingest": lambda p, j: {"ingested": 1}},
                      job_queue=q, once=True)
    assert done == 1
    assert q.get(job["id"])["status"] == "succeeded"


def test_redis_unconfigured_falls_back(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert RedisQueue("").status()["active"] is False
    assert isinstance(jobs_mod.get_queue(), InProcessQueue)


def test_compose_represents_architecture():
    text = (ROOT / "docker-compose.yml").read_text()
    for svc in ("app:", "worker:", "postgres:", "redis:", "clamav:"):
        assert svc in text
    assert "pgvector/pgvector:pg16" in text
    assert "healthcheck" in text and "127.0.0.1:8000:8000" in text
    assert "scripts/worker.py" in text
    assert (ROOT / "scripts" / "worker.py").exists()


def test_deep_scan_docs_no_longer_contradict_code():
    assert (ROOT / "app" / "deep_scan.py").exists()
    readme = (ROOT / "README.md").read_text()
    arch = (ROOT / "docs" / "architecture.md").read_text()
    assert "SSRF-safe optional URL fetching" not in readme.split("## Roadmap")[1].split("##")[0] \
        or "Delivered" in readme
    assert "not in the MVP core" not in arch
    assert "implemented" in arch.lower().split("deep-scan")[1][:120]
