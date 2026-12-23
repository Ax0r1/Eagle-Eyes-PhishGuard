"""Asynchronous job queue (v6): Redis transport, in-process fallback.

Job types: ``analyse``, ``feed_ingest``, ``report``. With ``REDIS_URL``
set and the optional ``redis`` package installed, jobs are pushed to a
Redis list (LPUSH/BRPOP) with a per-job hash for status; failures retry
up to ``max_attempts`` then land on a dead-letter list. Without Redis,
an in-process queue provides the same interface for single-container
local mode — ``status()`` states which backend is actually active, and
Redis is only reported active after a successful PING.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

try:  # optional dependency, guarded
    import redis  # type: ignore
except Exception:  # noqa: BLE001
    redis = None  # type: ignore

JOB_TYPES = ("analyse", "feed_ingest", "report")
QUEUE_KEY = "phishguard:jobs"
DLQ_KEY = "phishguard:jobs:dead"
JOB_KEY = "phishguard:job:{id}"
IDEMPOTENCY_KEY = "phishguard:idem:{org}:{key}"


def _new_job(job_type: str, payload: dict, org_id: str,
             idempotency_key: str | None, max_attempts: int) -> dict:
    if job_type not in JOB_TYPES:
        raise ValueError(f"job type must be one of {JOB_TYPES}")
    return {"id": uuid.uuid4().hex, "type": job_type,
            "payload": payload or {}, "org_id": org_id or "default",
            "idempotency_key": idempotency_key, "status": "queued",
            "attempts": 0, "max_attempts": max(1, int(max_attempts)),
            "result": None, "error": None,
            "created_at": time.time(), "updated_at": time.time()}


class InProcessQueue:
    """Thread-safe fallback with identical semantics (single container)."""

    backend = "in_process"

    def __init__(self):
        self._q: queue.Queue = queue.Queue()
        self._jobs: dict[str, dict] = {}
        self._idem: dict[tuple, str] = {}
        self._dead: list[dict] = []
        self._lock = threading.Lock()

    def status(self) -> dict[str, Any]:
        return {"backend": self.backend, "active": True,
                "queued": self._q.qsize(), "dead": len(self._dead),
                "detail": "in-process queue (no REDIS_URL / redis package)"}

    def enqueue(self, job_type, payload=None, org_id="default",
                idempotency_key=None, max_attempts=3) -> dict:
        with self._lock:
            if idempotency_key:
                existing = self._idem.get((org_id, idempotency_key))
                if existing and existing in self._jobs:
                    return dict(self._jobs[existing])
            job = _new_job(job_type, payload, org_id,
                           idempotency_key, max_attempts)
            self._jobs[job["id"]] = job
            if idempotency_key:
                self._idem[(org_id, idempotency_key)] = job["id"]
        self._q.put(job["id"])
        return dict(job)

    def get(self, job_id: str, org_id: str | None = None) -> dict | None:
        job = self._jobs.get(job_id)
        if job is None or (org_id and job["org_id"] != org_id):
            return None
        return dict(job)

    def _update(self, job: dict) -> None:
        job["updated_at"] = time.time()
        self._jobs[job["id"]] = job

    def pop(self, timeout: float = 1.0) -> dict | None:
        try:
            job_id = self._q.get(timeout=timeout)
        except queue.Empty:
            return None
        return self._jobs.get(job_id)

    def requeue(self, job: dict) -> None:
        self._update(job)
        self._q.put(job["id"])

    def dead_letter(self, job: dict) -> None:
        job["status"] = "dead"
        self._update(job)
        self._dead.append(dict(job))

    def dead(self) -> list[dict]:
        return [dict(j) for j in self._dead]


class RedisQueue:
    """Redis-backed queue. ``client`` is injectable for tests."""

    backend = "redis"

    def __init__(self, url: str = "", client: Any = None):
        self.url = url or os.environ.get("REDIS_URL", "")
        self._client = client

    @property
    def driver_available(self) -> bool:
        return redis is not None or self._client is not None

    @property
    def configured(self) -> bool:
        return bool(self.url or self._client) and self.driver_available

    def client(self):
        if self._client is None:
            if not self.configured:
                raise RuntimeError("Redis not configured (REDIS_URL/driver)")
            self._client = redis.Redis.from_url(self.url,
                                                decode_responses=True)
        return self._client

    def status(self) -> dict[str, Any]:
        base = {"backend": self.backend, "url_configured": bool(self.url),
                "driver_installed": redis is not None,
                "configured": self.configured, "active": False}
        if not self.configured:
            base["detail"] = ("REDIS_URL unset or redis package missing; "
                              "in-process fallback active")
            return base
        try:
            base["active"] = bool(self.client().ping())
            base["queued"] = int(self.client().llen(QUEUE_KEY))
            base["dead"] = int(self.client().llen(DLQ_KEY))
        except Exception as exc:  # noqa: BLE001
            base["detail"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return base

    def _save(self, job: dict) -> None:
        job["updated_at"] = time.time()
        self.client().hset(JOB_KEY.format(id=job["id"]),
                           mapping={"data": json.dumps(job)})

    def enqueue(self, job_type, payload=None, org_id="default",
                idempotency_key=None, max_attempts=3) -> dict:
        client = self.client()
        if idempotency_key:
            key = IDEMPOTENCY_KEY.format(org=org_id, key=idempotency_key)
            existing = client.get(key)
            if existing:
                found = self.get(existing)
                if found:
                    return found
        job = _new_job(job_type, payload, org_id,
                       idempotency_key, max_attempts)
        self._save(job)
        if idempotency_key:
            client.set(IDEMPOTENCY_KEY.format(org=org_id,
                                              key=idempotency_key),
                       job["id"], nx=True)
        client.lpush(QUEUE_KEY, job["id"])
        return dict(job)

    def get(self, job_id: str, org_id: str | None = None) -> dict | None:
        raw = self.client().hget(JOB_KEY.format(id=job_id), "data")
        if not raw:
            return None
        job = json.loads(raw)
        if org_id and job.get("org_id") != org_id:
            return None
        return job

    def pop(self, timeout: float = 1.0) -> dict | None:
        item = self.client().brpop(QUEUE_KEY, timeout=max(1, int(timeout)))
        if not item:
            return None
        return self.get(item[1])

    def requeue(self, job: dict) -> None:
        self._save(job)
        self.client().lpush(QUEUE_KEY, job["id"])

    def dead_letter(self, job: dict) -> None:
        job["status"] = "dead"
        self._save(job)
        self.client().lpush(DLQ_KEY, job["id"])

    def dead(self) -> list[dict]:
        ids = self.client().lrange(DLQ_KEY, 0, -1)
        return [j for j in (self.get(i) for i in ids) if j]


def get_queue() -> RedisQueue | InProcessQueue:
    """Redis only when configured; the fallback is always available."""
    rq = RedisQueue()
    return rq if rq.configured else InProcessQueue()


def process_one(job_queue, handlers: dict[str, Callable],
                timeout: float = 1.0) -> dict | None:
    """Pop and run one job; retry with attempt counting, then DLQ."""
    job = job_queue.pop(timeout=timeout)
    if job is None:
        return None
    handler = handlers.get(job["type"])
    job["status"] = "running"
    job["attempts"] += 1
    if handler is None:
        job["error"] = f"no handler for job type {job['type']}"
        job_queue.dead_letter(job)
        return job
    try:
        job["result"] = handler(job["payload"], job)
        job["status"] = "succeeded"
        job["error"] = None
        job_queue._save(job) if hasattr(job_queue, "_save") \
            else job_queue._update(job)
    except Exception as exc:  # noqa: BLE001 - worker must survive jobs
        job["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        if job["attempts"] >= job["max_attempts"]:
            job_queue.dead_letter(job)
        else:
            job["status"] = "queued"
            job_queue.requeue(job)
    return job


def run_worker(handlers: dict[str, Callable], job_queue=None,
               once: bool = False, poll_timeout: float = 2.0) -> int:
    """Worker loop for an independent process (scripts/worker.py).

    Returns the number of jobs processed. ``once=True`` drains the queue
    and exits (used by tests and one-shot batch runs).
    """
    job_queue = job_queue or get_queue()
    processed = 0
    while True:
        job = process_one(job_queue, handlers, timeout=poll_timeout)
        if job is None:
            if once:
                return processed
            continue
        processed += 1


def default_handlers() -> dict[str, Callable]:
    """Real handlers wired to existing engines (imported lazily)."""
    def analyse(payload, job):
        from dataclasses import fields as dc_fields

        from .orchestrator import Orchestrator
        from .schemas import AnalysisRequest
        allowed = {f.name for f in dc_fields(AnalysisRequest)}
        req = AnalysisRequest(**{k: v for k, v in (payload or {}).items()
                                 if k in allowed})
        return Orchestrator().analyse(req).to_dict()

    def feed_ingest(payload, job):
        from .threat_intel_layer import ThreatIntelService
        layer = ThreatIntelService()
        return layer.ingest_text(payload.get("text", ""),
                                 source=payload.get("source", "job"))

    def report(payload, job):
        from .cases import default_store
        from .report_export import stix_bundle
        store = default_store()
        case = store.get_case(int(payload["case_id"]),
                              org_id=job.get("org_id"))
        if case is None:
            raise ValueError("case not found for this organisation")
        return {"case_id": case["id"],
                "stix": stix_bundle(case["report"])}

    return {"analyse": analyse, "feed_ingest": feed_ingest,
            "report": report}
