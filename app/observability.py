"""Observability: Prometheus metrics, deep health, JSON logs, backup.

Stdlib only. Metrics are process-local counters/histograms rendered in
Prometheus text exposition format. Backup uses SQLite's online backup
API and writes a manifest with a SHA-256 of the snapshot; restore
verifies the checksum before replacing anything.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .redaction import redact

_LATENCY_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


class Metrics:
    """Thread-safe counters + latency histogram (process-local)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: dict[tuple[str, int], int] = {}
        self.analyses: dict[str, int] = {}
        self.engine_failures: dict[str, int] = {}
        self._lat_counts = [0] * (len(_LATENCY_BUCKETS) + 1)
        self._lat_sum = 0.0
        self._lat_n = 0
        self.started_at = time.time()

    def record_request(self, method: str, status: int, seconds: float) -> None:
        with self._lock:
            key = (method.upper(), int(status))
            self.requests[key] = self.requests.get(key, 0) + 1
            for i, bound in enumerate(_LATENCY_BUCKETS):
                if seconds <= bound:
                    self._lat_counts[i] += 1
                    break
            else:
                self._lat_counts[-1] += 1
            self._lat_sum += seconds
            self._lat_n += 1

    def record_analysis(self, verdict: str,
                        engine_status: list[dict] | None = None) -> None:
        with self._lock:
            self.analyses[verdict] = self.analyses.get(verdict, 0) + 1
            for engine in engine_status or []:
                if engine.get("status") == "failed":
                    name = str(engine.get("name", "unknown"))
                    self.engine_failures[name] = \
                        self.engine_failures.get(name, 0) + 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP phishguard_http_requests_total HTTP requests by method/status",
            "# TYPE phishguard_http_requests_total counter",
        ]
        with self._lock:
            for (method, status), n in sorted(self.requests.items()):
                lines.append(
                    f'phishguard_http_requests_total'
                    f'{{method="{method}",status="{status}"}} {n}')
            lines += [
                "# HELP phishguard_analyses_total Analyses by verdict",
                "# TYPE phishguard_analyses_total counter",
            ]
            for verdict, n in sorted(self.analyses.items()):
                lines.append(
                    f'phishguard_analyses_total{{verdict="{verdict}"}} {n}')
            lines += [
                "# HELP phishguard_engine_failures_total Engine failures",
                "# TYPE phishguard_engine_failures_total counter",
            ]
            for name, n in sorted(self.engine_failures.items()):
                lines.append(
                    f'phishguard_engine_failures_total{{engine="{name}"}} {n}')
            lines += [
                "# HELP phishguard_http_request_duration_seconds Latency",
                "# TYPE phishguard_http_request_duration_seconds histogram",
            ]
            cumulative = 0
            for bound, n in zip(_LATENCY_BUCKETS, self._lat_counts):
                cumulative += n
                lines.append(
                    "phishguard_http_request_duration_seconds_bucket"
                    f'{{le="{bound}"}} {cumulative}')
            cumulative += self._lat_counts[-1]
            lines.append(
                "phishguard_http_request_duration_seconds_bucket"
                f'{{le="+Inf"}} {cumulative}')
            lines.append(
                f"phishguard_http_request_duration_seconds_sum {self._lat_sum:.6f}")
            lines.append(
                f"phishguard_http_request_duration_seconds_count {self._lat_n}")
            lines += [
                "# HELP phishguard_uptime_seconds Process uptime",
                "# TYPE phishguard_uptime_seconds gauge",
                f"phishguard_uptime_seconds {time.time() - self.started_at:.1f}",
                "# HELP phishguard_info Build info",
                "# TYPE phishguard_info gauge",
                f'phishguard_info{{version="{__version__}"}} 1',
            ]
        return "\n".join(lines) + "\n"


METRICS = Metrics()


# -- structured JSON logging ------------------------------------------- #
class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        if getattr(record, "fields", None):
            payload.update(record.fields)
        return json.dumps(payload, ensure_ascii=False, default=str)


def get_logger(name: str = "phishguard") -> logging.Logger:
    logger = logging.getLogger(name)
    if not any(isinstance(h.formatter, _JsonFormatter)
               for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(_JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(os.environ.get("PHISHGUARD_LOG_LEVEL", "INFO"))
        logger.propagate = False
    return logger


def log_event(event: str, **fields: Any) -> None:
    safe = {k: (redact(v) if isinstance(v, str) else v)
            for k, v in fields.items()}
    get_logger().info(event, extra={"fields": {"event": event, **safe}})


# -- deep health -------------------------------------------------------- #
def deep_health(db_path: str | Path | None = None) -> dict[str, Any]:
    from .integrations import integrations_status

    path = str(db_path or os.environ.get(
        "PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
    db_ok, db_detail = True, "ok"
    try:
        if path == ":memory:":
            db_detail = "memory"
        else:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True,
                                   timeout=5)
            try:
                result = conn.execute("PRAGMA quick_check").fetchone()[0]
                db_ok = result == "ok"
                db_detail = str(result)
            finally:
                conn.close()
    except Exception as exc:  # noqa: BLE001
        db_ok, db_detail = False, type(exc).__name__
    providers = integrations_status().get("providers", [])
    configured = sum(1 for p in providers if p.get("configured"))
    return {
        "status": "ok" if db_ok else "degraded",
        "service": "Eagle-Eyes-PhishGuard",
        "version": __version__,
        "database": {"ok": db_ok, "detail": db_detail},
        "integrations": {"configured": configured,
                         "total": len(providers)},
        "uptime_seconds": round(time.time() - METRICS.started_at, 1),
    }


# -- backup / restore --------------------------------------------------- #
def backup_dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_BACKUP_DIR", "./backups"))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup(db_path: str | Path | None = None,
                  dest_dir: str | Path | None = None) -> dict[str, Any]:
    """Online-backup the SQLite DB; returns manifest dict."""
    source = Path(db_path or os.environ.get(
        "PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
    if str(source) == ":memory:" or not source.exists():
        raise FileNotFoundError(f"database not found: {source}")
    dest = Path(dest_dir) if dest_dir else backup_dir()
    dest.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    snapshot = dest / f"phishguard-{stamp}.db"
    src_conn = sqlite3.connect(str(source), timeout=10)
    dst_conn = sqlite3.connect(str(snapshot))
    try:
        src_conn.backup(dst_conn)  # online backup, WAL-safe
    finally:
        dst_conn.close()
        src_conn.close()
    manifest = {
        "file": snapshot.name,
        "created_at": datetime.now(UTC).isoformat(),
        "version": __version__,
        "sha256": _sha256(snapshot),
        "size_bytes": snapshot.stat().st_size,
        "source": str(source),
    }
    (dest / f"{snapshot.name}.manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    log_event("backup_created", file=snapshot.name)
    return manifest


def list_backups(dest_dir: str | Path | None = None) -> list[dict[str, Any]]:
    dest = Path(dest_dir) if dest_dir else backup_dir()
    if not dest.exists():
        return []
    out = []
    for manifest_path in sorted(dest.glob("*.manifest.json")):
        try:
            out.append(json.loads(manifest_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def restore_backup(backup_file: str | Path,
                   db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify checksum + integrity, then atomically replace the DB."""
    snapshot = Path(backup_file)
    manifest_path = Path(f"{snapshot}.manifest.json")
    if not snapshot.exists() or not manifest_path.exists():
        raise FileNotFoundError("backup or manifest not found")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if _sha256(snapshot) != manifest.get("sha256"):
        raise ValueError("backup checksum mismatch; refusing restore")
    conn = sqlite3.connect(f"file:{snapshot}?mode=ro", uri=True)
    try:
        if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("backup failed integrity check")
    finally:
        conn.close()
    target = Path(db_path or os.environ.get(
        "PHISHGUARD_CASE_DB", "./phishguard_cases.db"))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".restore-tmp")
    shutil.copyfile(snapshot, tmp)
    os.replace(tmp, target)
    for suffix in ("-wal", "-shm"):
        stale = Path(f"{target}{suffix}")
        if stale.exists():
            stale.unlink()
    log_event("backup_restored", file=snapshot.name)
    return {"restored": snapshot.name, "target": str(target),
            "sha256": manifest["sha256"]}
