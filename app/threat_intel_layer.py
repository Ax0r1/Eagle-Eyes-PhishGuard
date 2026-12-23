"""Unified threat-intelligence service (v5).

One place for indicator normalisation, feed ingestion (txt/CSV/JSON/
STIX bundle), deduplication, expiry/freshness, confidence and
provenance tracking, reputation history (SQLite) and evidence-bearing
lookups. External provider adapters from :mod:`app.integrations`
(URLhaus, PhishTank, Google Safe Browsing, VirusTotal) are wired into
:meth:`ThreatIntelService.lookup_all` with their honest
``unconfigured`` / ``error`` states preserved — a missing key or a
failed request is never reported as "clean".

Feeds are operator-supplied (text passed in or files on disk); nothing
is downloaded automatically.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .integrations import ADAPTERS
from .threat_intel import normalise_url, registrable_domain

INDICATOR_TYPES = ("url", "domain", "ip", "hash", "email", "phone")
_HASH_RE = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-()]{5,19}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

DEFAULT_TTL_DAYS = int(os.environ.get("PHISHGUARD_TI_TTL_DAYS", "90"))


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


@dataclass(slots=True)
class Indicator:
    type: str
    value: str  # normalised
    source: str = "manual"
    confidence: float = 0.8  # 0..1
    first_seen: str = ""
    last_seen: str = ""
    expires_at: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.type}:{self.value}"

    def expired(self, at: datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        try:
            exp = datetime.fromisoformat(self.expires_at)
        except ValueError:
            return False
        return exp <= (at or _now())

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "source": self.source,
                "confidence": self.confidence, "first_seen": self.first_seen,
                "last_seen": self.last_seen, "expires_at": self.expires_at,
                "tags": list(self.tags)}


def normalise_indicator(raw: str, hint: str = "") -> Indicator | None:
    """Normalise one raw indicator; ``None`` when unrecognisable."""
    value = (raw or "").strip().strip(",;\"'")
    if not value:
        return None
    lowered = value.lower()
    hint = hint.lower().strip()

    if hint == "hash" or _HASH_RE.match(lowered):
        return Indicator("hash", lowered) if _HASH_RE.match(lowered) else None
    if hint == "email" or _EMAIL_RE.match(lowered):
        return Indicator("email", lowered) if _EMAIL_RE.match(lowered) else None
    # IP (v4/v6), optionally bracketed
    ip_candidate = value.strip("[]")
    try:
        return Indicator("ip", str(ipaddress.ip_address(ip_candidate)))
    except ValueError:
        pass
    if "://" in value or hint == "url":
        url = normalise_url(value if "://" in value else f"https://{value}")
        return Indicator("url", url) if url else None
    if _DOMAIN_RE.match(lowered.rstrip(".")):
        return Indicator("domain", lowered.rstrip("."))
    if hint == "phone" or _PHONE_RE.match(value):
        digits = re.sub(r"[^0-9+]", "", value)
        if digits.startswith("+"):
            digits = "+" + digits[1:].replace("+", "")
        if 7 <= len(digits.lstrip("+")) <= 15:
            return Indicator("phone", digits)
    return None


def _parse_stix_pattern(pattern: str) -> list[Indicator]:
    """Extract indicators from a STIX 2.1 pattern string."""
    out: list[Indicator] = []
    mapping = {"url": "url", "domain-name": "domain",
               "ipv4-addr": "ip", "ipv6-addr": "ip",
               "email-addr": "email"}
    for obj, val in re.findall(r"\[([\w-]+):value\s*=\s*'((?:\\.|[^'])*)'\]",
                               pattern or ""):
        val = val.replace("\\'", "'").replace("\\\\", "\\")
        ind = normalise_indicator(val, mapping.get(obj, ""))
        if ind:
            out.append(ind)
    for algo, val in re.findall(
            r"\[file:hashes\.'?([\w-]+)'?\s*=\s*'([a-fA-F0-9]+)'\]", pattern or ""):
        ind = normalise_indicator(val, "hash")
        if ind:
            ind.tags.append(algo.lower())
            out.append(ind)
    return out


class ThreatIntelService:
    """SQLite-backed TI store + lookup orchestration."""

    def __init__(self, db_path: str | Path = ":memory:",
                 ttl_days: int = DEFAULT_TTL_DAYS):
        self.db_path = str(db_path)
        self.ttl_days = ttl_days
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS ti_indicators (
                key TEXT PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,
                source TEXT NOT NULL, confidence REAL NOT NULL,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                expires_at TEXT, tags TEXT NOT NULL DEFAULT '[]',
                seen_count INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS ti_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,
                event TEXT NOT NULL, source TEXT NOT NULL,
                confidence REAL, at TEXT NOT NULL, detail TEXT);
            CREATE TABLE IF NOT EXISTS ti_feeds (
                source TEXT PRIMARY KEY, last_ingest TEXT, entries INTEGER,
                accepted INTEGER, rejected INTEGER, status TEXT);
        """)
        self._conn.commit()

    # -- ingestion ---------------------------------------------------- #
    def ingest(self, indicators: list[Indicator], source: str) -> dict:
        now = _now()
        accepted = duplicates = 0
        for ind in indicators:
            ind.source = source
            ind.first_seen = ind.first_seen or _iso(now)
            ind.last_seen = _iso(now)
            if not ind.expires_at and self.ttl_days > 0:
                ind.expires_at = _iso(now + timedelta(days=self.ttl_days))
            cur = self._conn.execute(
                "SELECT confidence, first_seen FROM ti_indicators WHERE key=?",
                (ind.key,))
            row = cur.fetchone()
            if row:
                duplicates += 1
                self._conn.execute(
                    "UPDATE ti_indicators SET last_seen=?, expires_at=?,"
                    " confidence=MAX(confidence,?), seen_count=seen_count+1,"
                    " source=? WHERE key=?",
                    (ind.last_seen, ind.expires_at, ind.confidence, source,
                     ind.key))
                event = "re_seen"
            else:
                accepted += 1
                self._conn.execute(
                    "INSERT INTO ti_indicators VALUES (?,?,?,?,?,?,?,?,?,1)",
                    (ind.key, ind.type, ind.value, source, ind.confidence,
                     ind.first_seen, ind.last_seen, ind.expires_at,
                     json.dumps(ind.tags)))
                event = "ingested"
            self._conn.execute(
                "INSERT INTO ti_history (key,event,source,confidence,at)"
                " VALUES (?,?,?,?,?)",
                (ind.key, event, source, ind.confidence, _iso(now)))
        self._conn.commit()
        return {"source": source, "accepted": accepted,
                "duplicates": duplicates, "total": len(indicators)}

    def ingest_text(self, text: str, source: str, fmt: str = "auto") -> dict:
        indicators, rejected = parse_feed(text, fmt)
        result = self.ingest(indicators, source)
        result["rejected"] = rejected
        self._conn.execute(
            "INSERT INTO ti_feeds VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(source) DO UPDATE SET last_ingest=excluded.last_ingest,"
            " entries=excluded.entries, accepted=excluded.accepted,"
            " rejected=excluded.rejected, status=excluded.status",
            (source, _iso(_now()), len(indicators) + rejected,
             result["accepted"], rejected, "ok"))
        self._conn.commit()
        return result

    def ingest_file(self, path: str | Path, source: str = "") -> dict:
        p = Path(path)
        if not p.is_file():
            return {"source": source or str(p), "status": "error",
                    "error": "feed file not found", "accepted": 0}
        fmt = {".json": "json", ".csv": "csv"}.get(p.suffix.lower(), "auto")
        return self.ingest_text(p.read_text(encoding="utf-8", errors="replace"),
                                source or p.name, fmt)

    # -- lookup -------------------------------------------------------- #
    def lookup(self, raw: str) -> dict:
        """Local-store lookup with evidence; expired != malicious."""
        ind = normalise_indicator(raw)
        if ind is None:
            return {"query": raw, "status": "unrecognised", "malicious": None,
                    "evidence": []}
        candidates = [ind]
        if ind.type == "url":
            host = urlparse(ind.value).hostname or ""
            if host:
                candidates.append(Indicator("domain", host))
                reg = registrable_domain(host)
                if reg != host:
                    candidates.append(Indicator("domain", reg))
        evidence: list[dict] = []
        for cand in candidates:
            row = self._conn.execute(
                "SELECT * FROM ti_indicators WHERE key=?", (cand.key,)).fetchone()
            if not row:
                continue
            expired = Indicator(row["type"], row["value"],
                                expires_at=row["expires_at"] or "").expired()
            evidence.append({
                "code": "ti_match_expired" if expired else "ti_match",
                "match_type": cand.type, "value": cand.value,
                "source": row["source"], "confidence": row["confidence"],
                "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                "expires_at": row["expires_at"], "seen_count": row["seen_count"],
                "expired": expired})
            self._conn.execute(
                "INSERT INTO ti_history (key,event,source,confidence,at)"
                " VALUES (?,?,?,?,?)",
                (cand.key, "lookup_hit", "local", row["confidence"], _iso(_now())))
        self._conn.commit()
        live = [e for e in evidence if not e["expired"]]
        return {"query": raw, "normalised": ind.to_dict(),
                "status": "ok", "malicious": bool(live),
                "confidence": max((e["confidence"] for e in live), default=0.0),
                "evidence": evidence}

    def lookup_all(self, raw: str, include_providers: bool = True) -> dict:
        """Local store + external providers, honest states throughout."""
        result = self.lookup(raw)
        providers: list[dict] = []
        ind = normalise_indicator(raw)
        if include_providers and ind is not None and ind.type in ("url", "domain"):
            url = ind.value if ind.type == "url" else f"https://{ind.value}/"
            providers = [a.lookup_url(url) for a in ADAPTERS.values()]
        result["providers"] = providers
        provider_hits = [p for p in providers if p.get("malicious")]
        if provider_hits and not result.get("malicious"):
            result["malicious"] = True
            result["evidence"] = result.get("evidence", []) + [
                {"code": "ti_provider_match", "source": p["provider"],
                 "detail": p.get("detail", {})} for p in provider_hits]
        result["providers_configured"] = sum(
            1 for p in providers if p.get("status") != "unconfigured")
        return result

    # -- maintenance / health ------------------------------------------ #
    def purge_expired(self) -> int:
        cur = self._conn.execute(
            "DELETE FROM ti_indicators WHERE expires_at IS NOT NULL"
            " AND expires_at <= ?", (_iso(_now()),))
        self._conn.commit()
        return cur.rowcount

    def history(self, raw: str, limit: int = 50) -> list[dict]:
        ind = normalise_indicator(raw)
        if ind is None:
            return []
        rows = self._conn.execute(
            "SELECT * FROM ti_history WHERE key=? ORDER BY id DESC LIMIT ?",
            (ind.key, limit)).fetchall()
        return [dict(r) for r in rows]

    def feed_health(self) -> dict:
        feeds = [dict(r) for r in
                 self._conn.execute("SELECT * FROM ti_feeds").fetchall()]
        total = self._conn.execute(
            "SELECT COUNT(*) c FROM ti_indicators").fetchone()["c"]
        expired = self._conn.execute(
            "SELECT COUNT(*) c FROM ti_indicators WHERE expires_at <= ?",
            (_iso(_now()),)).fetchone()["c"]
        by_type = {r["type"]: r["c"] for r in self._conn.execute(
            "SELECT type, COUNT(*) c FROM ti_indicators GROUP BY type")}
        return {"feeds": feeds, "indicators": total, "expired": expired,
                "by_type": by_type,
                "providers": [a.status() for a in ADAPTERS.values()]}

    def fingerprint(self) -> str:
        rows = self._conn.execute(
            "SELECT key FROM ti_indicators ORDER BY key").fetchall()
        return hashlib.sha256(
            "\n".join(r["key"] for r in rows).encode()).hexdigest()


def parse_feed(text: str, fmt: str = "auto") -> tuple[list[Indicator], int]:
    """Parse txt / CSV / JSON / STIX-bundle feed text."""
    stripped = (text or "").strip()
    if fmt == "auto":
        if stripped.startswith(("{", "[")):
            fmt = "json"
        elif stripped and "," in stripped.splitlines()[0]:
            fmt = "csv"
        else:
            fmt = "txt"
    indicators: list[Indicator] = []
    rejected = 0

    def add(raw: str, hint: str = "", confidence: float = 0.8,
            tags: list[str] | None = None) -> None:
        nonlocal rejected
        ind = normalise_indicator(str(raw), hint)
        if ind is None:
            rejected += 1
            return
        ind.confidence = max(0.0, min(1.0, confidence))
        if tags:
            ind.tags.extend(tags)
        indicators.append(ind)

    if fmt == "json":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return [], 1
        if isinstance(data, dict) and data.get("type") == "bundle":
            for obj in data.get("objects", []):
                if obj.get("type") == "indicator" and obj.get("pattern"):
                    conf = float(obj.get("confidence", 80)) / 100.0
                    for ind in _parse_stix_pattern(obj["pattern"]):
                        ind.confidence = conf
                        ind.tags.extend(obj.get("labels", []))
                        indicators.append(ind)
                elif obj.get("type") in ("url", "domain-name", "ipv4-addr",
                                         "ipv6-addr", "email-addr"):
                    add(obj.get("value", ""))
            return indicators, rejected
        items = data if isinstance(data, list) else data.get(
            "indicators", data.get("data", []))
        for item in items if isinstance(items, list) else []:
            if isinstance(item, str):
                add(item)
            elif isinstance(item, dict):
                add(item.get("value") or item.get("url")
                    or item.get("domain") or item.get("indicator", ""),
                    item.get("type", ""),
                    float(item.get("confidence", 0.8)))
        return indicators, rejected

    if fmt == "csv":
        lines = [ln for ln in stripped.splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
        if not lines:
            return [], 0
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        fields = [f.lower().strip() for f in (reader.fieldnames or [])]
        col = next((f for f in fields if f in
                    ("url", "domain", "host", "indicator", "ioc", "value")), None)
        if col is None:  # headerless: treat every line as txt
            return parse_feed("\n".join(lines), "txt")
        orig = (reader.fieldnames or [])[fields.index(col)]
        for row in reader:
            add(row.get(orig, ""))
        return indicators, rejected

    for line in stripped.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            add(line.split()[0])
    return indicators, rejected
