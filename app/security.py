"""API security: API-key auth with roles, rate limiting, audit log.

Stdlib only. Auth is OPTIONAL for local use: when ``PHISHGUARD_API_KEYS``
is unset the API is open (local-first default). When set, format is a
comma list of ``key:role[:org]`` entries (role optional, defaults to
analyst; org binds the key to one tenant)::

    PHISHGUARD_API_KEYS="s3cret-admin:admin,team-key:analyst:acme,ro-key:viewer:acme"

Roles: ``viewer`` (read), ``analyst`` (read + analyse + feedback),
``admin`` (everything incl. delete). Keys are compared in constant time
and never logged or returned.

Rate limiting is an in-memory token bucket per API key (or client IP
when unauthenticated): ``PHISHGUARD_RATE_LIMIT`` requests/minute
(default 120), burst = same.

The audit log is append-only JSONL with a SHA-256 hash chain
(``PHISHGUARD_AUDIT_LOG``, default ``./phishguard_audit.jsonl``); each
record links to the previous record's hash so tampering is detectable
via :func:`verify_audit_chain`. Only redacted summaries are recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .redaction import redact

logger = logging.getLogger(__name__)

ROLES = ("viewer", "analyst", "admin")
_ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}


def parse_api_identities(
        raw: str | None = None) -> dict[str, tuple[str, str | None]]:
    """Parse ``key:role[:org],...`` into {key: (role, org|None)}."""
    raw = os.environ.get("PHISHGUARD_API_KEYS", "") if raw is None else raw
    identities: dict[str, tuple[str, str | None]] = {}
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        parts = [part.strip() for part in entry.split(":")]
        key = parts[0]
        role = parts[1].lower() if len(parts) > 1 else ""
        org = parts[2] if len(parts) > 2 and parts[2] else None
        if key:
            identities[key] = (role if role in ROLES else "analyst", org)
    return identities


def parse_api_keys(raw: str | None = None) -> dict[str, str]:
    """Parse ``key:role[:org],...`` into {key: role} (back-compat)."""
    return {key: role for key, (role, _org)
            in parse_api_identities(raw).items()}


def auth_enabled() -> bool:
    return bool(parse_api_keys())


def authenticate(presented: str | None) -> str | None:
    """Return the role for a presented key, or None.

    When no keys are configured, returns "admin" (open local mode).
    Comparison is constant-time against every configured key.
    """
    identity = authenticate_identity(presented)
    return identity[0] if identity else None


def authenticate_identity(
        presented: str | None) -> tuple[str, str | None] | None:
    """Return (role, org|None) for a presented key, or None.

    Open local mode (no keys configured) returns ("admin", None);
    org then comes from the X-Org-Id header. Comparison is
    constant-time against every configured key.
    """
    identities = parse_api_identities()
    if not identities:
        return ("admin", None)
    if not presented:
        return None
    matched: tuple[str, str | None] | None = None
    for key, identity in identities.items():
        if hmac.compare_digest(presented, key):
            matched = identity
    return matched


def role_allows(role: str | None, minimum: str) -> bool:
    return role is not None and _ROLE_RANK.get(role, -1) >= _ROLE_RANK[minimum]


# --------------------------------------------------------------------- #
# Rate limiting (token bucket)
# --------------------------------------------------------------------- #
class RateLimiter:
    def __init__(self, per_minute: int | None = None):
        self.per_minute = per_minute or int(
            os.environ.get("PHISHGUARD_RATE_LIMIT", "120"))
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, identity: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        rate = self.per_minute / 60.0
        with self._lock:
            tokens, last = self._buckets.get(identity, (float(self.per_minute), now))
            tokens = min(float(self.per_minute), tokens + (now - last) * rate)
            if tokens < 1.0:
                self._buckets[identity] = (tokens, now)
                return False
            self._buckets[identity] = (tokens - 1.0, now)
            return True


_limiter: RateLimiter | None = None


def get_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = RateLimiter()
    return _limiter


# --------------------------------------------------------------------- #
# Audit log (hash-chained JSONL)
# --------------------------------------------------------------------- #
_audit_lock = threading.Lock()


def audit_path() -> Path:
    return Path(os.environ.get("PHISHGUARD_AUDIT_LOG",
                               "./phishguard_audit.jsonl"))


def _last_hash(path: Path) -> str:
    if not path.exists():
        return "GENESIS"
    last = "GENESIS"
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    last = json.loads(line).get("hash", last)
                except json.JSONDecodeError:
                    continue
    return last


def audit(event: str, actor_role: str | None, detail: dict[str, Any]) -> dict:
    """Append one redacted, hash-chained audit record. Never raises."""
    record = {
        "ts": datetime.now(UTC).isoformat(),
        "event": event,
        "actor_role": actor_role or "anonymous",
        "detail": json.loads(json.dumps(detail, default=str)),
    }
    record["detail"] = {
        k: (redact(v) if isinstance(v, str) else v)
        for k, v in record["detail"].items()
    }
    try:
        path = audit_path()
        with _audit_lock:
            record["prev"] = _last_hash(path)
            payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
            record["hash"] = hashlib.sha256(payload.encode()).hexdigest()
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:  # audit must never break the API
        logger.exception("audit log write failed")
    return record


def verify_audit_chain(path: Path | None = None) -> bool:
    path = path or audit_path()
    if not path.exists():
        return True
    prev = "GENESIS"
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("prev") != prev:
                return False
            claimed = record.pop("hash", None)
            payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
            if hashlib.sha256(payload.encode()).hexdigest() != claimed:
                return False
            prev = claimed
    return True


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    ),
}
