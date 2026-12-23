"""Threat-intelligence source adapters (v6): OpenPhish, MISP, and
attribution/freshness wrappers around URLhaus and PhishTank.

Honesty contract (same as :mod:`app.integrations`):

- A source without its configuration reports ``status: "unconfigured"``
  and ``malicious: None`` — never a fabricated clean verdict.
- A source is only ``active`` after a fetch from it has actually
  succeeded in this process (``last_success_at`` is set). Being
  configured is not being active.
- Network/HTTP/parse failures return ``status: "error"`` with the
  reason and ``malicious: None``.
- Every result carries ``source``, ``attribution``, ``fetched_at`` and
  freshness information so evidence can be cited with provenance.

Configuration comes from the environment only:
  OPENPHISH_FEED_URL (+ optional OPENPHISH_API_KEY),
  MISP_URL + MISP_API_KEY,
  URLHAUS_AUTH_KEY, PHISHTANK_API_KEY.

The HTTP layer is injectable (``fetcher``) so tests exercise the real
parsing/matching code against recorded-style payloads without network.
Fetcher signature::

    fetcher(method, url, headers, body, timeout)
        -> (status_code:int, headers:dict, body:bytes)
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from .threat_intel import normalise_url
from .threat_intel_layer import Indicator, ThreatIntelService

Fetcher = Callable[[str, str, dict, bytes | None, float],
                   tuple[int, dict, bytes]]

_TIMEOUT = float(os.environ.get("PHISHGUARD_TI_TIMEOUT", "10"))


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _env(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def default_fetcher(method: str, url: str, headers: dict,
                    body: bytes | None, timeout: float) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read() or b""


class SourceResult(dict):
    """Plain dict with the v6 source-result shape."""

    @classmethod
    def make(cls, source: str, attribution: str, status: str,
             malicious: bool | None, error: str | None = None,
             detail: dict | None = None,
             freshness: dict | None = None) -> SourceResult:
        return cls({
            "source": source,
            "attribution": attribution,
            "status": status,               # ok | unconfigured | error
            "malicious": malicious,         # None unless status == ok
            "fetched_at": _now_iso(),
            "error": error,
            "detail": detail or {},
            "freshness": freshness or {},
        })


class _BaseSource:
    name = "base"
    attribution = ""
    env_names: tuple[str, ...] = ()

    def __init__(self, fetcher: Fetcher | None = None,
                 timeout: float = _TIMEOUT):
        self.fetcher = fetcher or default_fetcher
        self.timeout = timeout
        self.last_success_at: str | None = None
        self.last_error: str | None = None

    @property
    def configured(self) -> bool:
        return False

    @property
    def active(self) -> bool:
        """True only after a real fetch from this source succeeded."""
        return self.last_success_at is not None

    def status(self) -> dict:
        return {"name": self.name, "attribution": self.attribution,
                "configured": self.configured, "active": self.active,
                "env": list(self.env_names),
                "last_success_at": self.last_success_at,
                "last_error": self.last_error}

    def _unconfigured(self) -> SourceResult:
        return SourceResult.make(self.name, self.attribution,
                                 "unconfigured", None,
                                 error="not configured: set "
                                       + "/".join(self.env_names))

    def _error(self, message: str) -> SourceResult:
        self.last_error = message
        return SourceResult.make(self.name, self.attribution, "error",
                                 None, error=message)

    def _ok(self, malicious: bool | None, detail: dict | None = None,
            freshness: dict | None = None) -> SourceResult:
        self.last_success_at = _now_iso()
        self.last_error = None
        return SourceResult.make(self.name, self.attribution, "ok",
                                 malicious, detail=detail,
                                 freshness=freshness)

    def _fetch(self, method: str, url: str, headers: dict,
               body: bytes | None = None) -> tuple[int, bytes]:
        status, _headers, payload = self.fetcher(
            method, url, headers, body, self.timeout)
        return status, payload


# --------------------------------------------------------------------------- #
# OpenPhish — plain-text feed of phishing URLs, one per line.
# --------------------------------------------------------------------------- #
class OpenPhishSource(_BaseSource):
    name = "openphish"
    attribution = "OpenPhish (openphish.com) phishing URL feed"
    env_names = ("OPENPHISH_FEED_URL", "OPENPHISH_API_KEY")

    def __init__(self, fetcher: Fetcher | None = None,
                 feed_url: str | None = None, api_key: str | None = None,
                 cache_ttl: float | None = None, **kw: Any):
        super().__init__(fetcher=fetcher, **kw)
        self._feed_url = feed_url
        self._api_key = api_key
        self.cache_ttl = (cache_ttl if cache_ttl is not None else float(
            os.environ.get("OPENPHISH_CACHE_TTL", "3600")))
        self._cache: tuple[float, list[str]] | None = None  # (mono, urls)

    @property
    def feed_url(self) -> str:
        return self._feed_url or _env("OPENPHISH_FEED_URL")

    @property
    def api_key(self) -> str:
        return self._api_key or _env("OPENPHISH_API_KEY")

    @property
    def configured(self) -> bool:
        return bool(self.feed_url)

    def _fetch_feed(self, force: bool = False) -> tuple[list[str], dict]:
        """Return (urls, freshness). Raises on transport/HTTP failure."""
        now = time.monotonic()
        if (not force and self._cache
                and now - self._cache[0] < self.cache_ttl):
            urls = self._cache[1]
            return urls, {"feed_fetched_at": self.last_success_at,
                          "cache_age_seconds": round(now - self._cache[0], 1),
                          "entries": len(urls), "from_cache": True}
        headers = {"Accept": "text/plain",
                   "User-Agent": "Eagle-Eyes-PhishGuard (defensive)"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        status, payload = self._fetch("GET", self.feed_url, headers)
        if status != 200:
            raise OSError(f"OpenPhish feed HTTP {status}")
        urls = [ln.strip() for ln in payload.decode("utf-8", "replace")
                .splitlines() if ln.strip() and not ln.startswith("#")]
        self._cache = (now, urls)
        self.last_success_at = _now_iso()
        self.last_error = None
        return urls, {"feed_fetched_at": self.last_success_at,
                      "cache_age_seconds": 0.0, "entries": len(urls),
                      "from_cache": False}

    def lookup(self, value: str) -> SourceResult:
        if not self.configured:
            return self._unconfigured()
        try:
            urls, freshness = self._fetch_feed()
        except Exception as exc:  # noqa: BLE001 - report, never fake clean
            return self._error(f"{type(exc).__name__}: {exc}")
        target = normalise_url(value if "://" in value
                               else f"https://{value}")
        target_host = (urlparse(target).hostname or "").lower()
        match = None
        for entry in urls:
            normalised = normalise_url(entry)
            if normalised == target:
                match = entry
                break
            if target_host and (urlparse(normalised).hostname or "") \
                    .lower() == target_host:
                match = match or entry
        return self._ok(bool(match),
                        detail={"matched_entry": match,
                                "match_scope": ("url" if match and
                                                normalise_url(match) == target
                                                else "host" if match
                                                else None)},
                        freshness=freshness)

    def sync(self, service: ThreatIntelService,
             force: bool = True) -> dict:
        """Ingest the whole feed into the TI layer with provenance."""
        if not self.configured:
            return {"source": self.name, "status": "unconfigured",
                    "accepted": 0, "error": "OPENPHISH_FEED_URL not set"}
        try:
            urls, freshness = self._fetch_feed(force=force)
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"
            return {"source": self.name, "status": "error", "accepted": 0,
                    "error": self.last_error}
        indicators = []
        for entry in urls:
            normalised = normalise_url(entry)
            if normalised:
                indicators.append(Indicator(
                    "url", normalised, confidence=0.9,
                    tags=["openphish", "phishing"]))
        result = service.ingest(indicators, source="openphish")
        return {"source": self.name, "status": "ok",
                "attribution": self.attribution, "freshness": freshness,
                **result}


# --------------------------------------------------------------------------- #
# MISP — REST attribute search on an operator-run instance.
# --------------------------------------------------------------------------- #
_MISP_TYPE_MAP = {
    "url": "url", "domain": "domain", "hostname": "domain",
    "ip-dst": "ip", "ip-src": "ip", "email-src": "email",
    "email-dst": "email", "md5": "hash", "sha1": "hash",
    "sha256": "hash", "phone-number": "phone",
}


class MISPSource(_BaseSource):
    name = "misp"
    attribution = "MISP threat-sharing instance (operator-configured)"
    env_names = ("MISP_URL", "MISP_API_KEY")

    def __init__(self, fetcher: Fetcher | None = None,
                 base_url: str | None = None, api_key: str | None = None,
                 verify_tls: bool = True, **kw: Any):
        super().__init__(fetcher=fetcher, **kw)
        self._base_url = base_url
        self._api_key = api_key
        # Recorded for the deployment layer; the stdlib fetcher always
        # verifies TLS. Disabling verification is not offered here.
        self.verify_tls = verify_tls

    @property
    def base_url(self) -> str:
        return (self._base_url or _env("MISP_URL")).rstrip("/")

    @property
    def api_key(self) -> str:
        return self._api_key or _env("MISP_API_KEY")

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    def _search(self, payload: dict) -> list[dict]:
        body = json.dumps({"returnFormat": "json", **payload}).encode()
        status, raw = self._fetch(
            "POST", f"{self.base_url}/attributes/restSearch",
            {"Authorization": self.api_key, "Accept": "application/json",
             "Content-Type": "application/json",
             "User-Agent": "Eagle-Eyes-PhishGuard (defensive)"}, body)
        if status != 200:
            raise OSError(f"MISP restSearch HTTP {status}")
        data = json.loads(raw.decode("utf-8", "replace") or "{}")
        response = data.get("response", data)
        if isinstance(response, dict):
            attrs = response.get("Attribute", [])
        elif isinstance(response, list):
            attrs = [a for item in response if isinstance(item, dict)
                     for a in item.get("Attribute", [])]
        else:
            attrs = []
        return [a for a in attrs if isinstance(a, dict)]

    def lookup(self, value: str) -> SourceResult:
        if not self.configured:
            return self._unconfigured()
        try:
            attrs = self._search({"value": value})
        except Exception as exc:  # noqa: BLE001
            return self._error(f"{type(exc).__name__}: {exc}")
        if not attrs:
            return self._ok(False, detail={"attributes": 0})
        to_ids = [a for a in attrs if a.get("to_ids")]
        newest = max((str(a.get("timestamp", "")) for a in attrs),
                     default="")
        detail = {
            "attributes": len(attrs),
            "to_ids": len(to_ids),
            "types": sorted({str(a.get("type", "")) for a in attrs}),
            "categories": sorted({str(a.get("category", ""))
                                  for a in attrs}),
            "event_ids": sorted({str(a.get("event_id", ""))
                                 for a in attrs})[:10],
        }
        freshness = {"newest_attribute_timestamp": newest or None}
        # Known to MISP but not flagged for IDS use: presence alone is
        # not a malicious verdict, so report malicious=None honestly.
        return self._ok(True if to_ids else None, detail=detail,
                        freshness=freshness)

    def sync(self, service: ThreatIntelService, limit: int = 1000) -> dict:
        if not self.configured:
            return {"source": self.name, "status": "unconfigured",
                    "accepted": 0, "error": "MISP_URL/MISP_API_KEY not set"}
        try:
            attrs = self._search({
                "type": sorted(_MISP_TYPE_MAP), "to_ids": True,
                "limit": max(1, min(int(limit), 10000))})
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"
            return {"source": self.name, "status": "error", "accepted": 0,
                    "error": self.last_error}
        indicators, rejected = [], 0
        for attr in attrs:
            kind = _MISP_TYPE_MAP.get(str(attr.get("type", "")))
            value = str(attr.get("value", "")).strip()
            if not kind or not value:
                rejected += 1
                continue
            if kind == "url":
                value = normalise_url(value) or value
            indicators.append(Indicator(
                kind, value.lower() if kind != "url" else value,
                confidence=0.85,
                tags=["misp", str(attr.get("category", "")).lower()]))
        result = service.ingest(indicators, source="misp")
        self.last_success_at = _now_iso()
        return {"source": self.name, "status": "ok",
                "attribution": self.attribution, "rejected": rejected,
                **result}


# --------------------------------------------------------------------------- #
# URLhaus / PhishTank wrappers — same endpoints as app.integrations,
# re-expressed with attribution, freshness and injectable transport.
# --------------------------------------------------------------------------- #
class URLhausSource(_BaseSource):
    name = "urlhaus"
    attribution = "URLhaus by abuse.ch (urlhaus.abuse.ch)"
    env_names = ("URLHAUS_AUTH_KEY",)
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    def __init__(self, fetcher: Fetcher | None = None,
                 api_key: str | None = None, **kw: Any):
        super().__init__(fetcher=fetcher, **kw)
        self._api_key = api_key

    @property
    def api_key(self) -> str:
        return self._api_key or _env(*self.env_names)

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def lookup(self, value: str) -> SourceResult:
        if not self.configured:
            return self._unconfigured()
        body = urllib.parse.urlencode({"url": value}).encode()
        try:
            status, raw = self._fetch(
                "POST", self.endpoint,
                {"Auth-Key": self.api_key,
                 "Content-Type": "application/x-www-form-urlencoded"},
                body)
            if status != 200:
                raise OSError(f"URLhaus HTTP {status}")
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
        except Exception as exc:  # noqa: BLE001
            return self._error(f"{type(exc).__name__}: {exc}")
        found = data.get("query_status") == "ok"
        return self._ok(found, detail={
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "tags": data.get("tags") or [],
            "reporter": data.get("reporter"),
        }, freshness={"data_as_of": data.get("date_added"),
                      "last_online": data.get("last_online")})


class PhishTankSource(_BaseSource):
    name = "phishtank"
    attribution = "PhishTank (phishtank.org) verified phishing database"
    env_names = ("PHISHTANK_API_KEY",)
    endpoint = "https://checkurl.phishtank.com/checkurl/"

    def __init__(self, fetcher: Fetcher | None = None,
                 api_key: str | None = None, **kw: Any):
        super().__init__(fetcher=fetcher, **kw)
        self._api_key = api_key

    @property
    def api_key(self) -> str:
        return self._api_key or _env(*self.env_names)

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def lookup(self, value: str) -> SourceResult:
        if not self.configured:
            return self._unconfigured()
        body = urllib.parse.urlencode(
            {"url": value, "format": "json",
             "app_key": self.api_key}).encode()
        try:
            status, raw = self._fetch(
                "POST", self.endpoint,
                {"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "phishtank/eagle-eyes-phishguard"}, body)
            if status != 200:
                raise OSError(f"PhishTank HTTP {status}")
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
        except Exception as exc:  # noqa: BLE001
            return self._error(f"{type(exc).__name__}: {exc}")
        results = data.get("results", {}) or {}
        in_db = bool(results.get("in_database"))
        verified = bool(results.get("verified"))
        valid = bool(results.get("valid"))
        return self._ok(in_db and verified and valid, detail={
            "in_database": in_db, "verified": verified, "valid": valid,
            "phish_id": results.get("phish_id"),
            "verified_at": results.get("verified_at"),
        }, freshness={"data_as_of": results.get("submission_time"),
                      "verified_at": results.get("verified_at")})


# --------------------------------------------------------------------------- #
# Registry helpers
# --------------------------------------------------------------------------- #
def build_sources(fetcher: Fetcher | None = None) -> dict[str, _BaseSource]:
    sources: list[_BaseSource] = [OpenPhishSource(fetcher),
                                  MISPSource(fetcher),
                                  URLhausSource(fetcher),
                                  PhishTankSource(fetcher)]
    return {s.name: s for s in sources}


def sources_status(sources: dict[str, _BaseSource] | None = None) -> dict:
    sources = sources or build_sources()
    rows = [s.status() for s in sources.values()]
    return {"sources": rows,
            "configured": sum(1 for r in rows if r["configured"]),
            "active": sum(1 for r in rows if r["active"]),
            "total": len(rows),
            "note": "active means a fetch from the source succeeded in "
                    "this process; configured alone is not active"}


def lookup_all_sources(value: str,
                       sources: dict[str, _BaseSource] | None = None,
                       service: ThreatIntelService | None = None) -> dict:
    """Query every source; optionally record confirmed hits into the
    TI layer with the source as provenance."""
    sources = sources or build_sources()
    results = [s.lookup(value) for s in sources.values()]
    hits = [r for r in results if r.get("malicious")]
    recorded = []
    if service is not None:
        for hit in hits:
            normalised = normalise_url(
                value if "://" in value else f"https://{value}")
            if normalised:
                service.ingest([Indicator(
                    "url", normalised, confidence=0.9,
                    tags=[hit["source"], "confirmed-hit"])],
                    source=hit["source"])
                recorded.append(hit["source"])
    return {"query": value, "results": results,
            "malicious": True if hits else (
                False if any(r["status"] == "ok" and r["malicious"] is False
                             for r in results) else None),
            "hit_sources": [r["source"] for r in hits],
            "recorded_into_ti_layer": recorded}


def sync_all(service: ThreatIntelService,
             sources: dict[str, _BaseSource] | None = None) -> list[dict]:
    """Feed-sync the bulk sources (OpenPhish, MISP). URLhaus/PhishTank
    are lookup-only here; their confirmed hits are recorded through
    :func:`lookup_all_sources`."""
    sources = sources or build_sources()
    out = []
    for name in ("openphish", "misp"):
        source = sources.get(name)
        if source is not None and hasattr(source, "sync"):
            out.append(source.sync(service))  # type: ignore[attr-defined]
    return out
