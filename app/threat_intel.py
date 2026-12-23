"""Operator-supplied threat-intel feed import (local files only).

Feeds are **never downloaded automatically**. The operator places a feed
file on disk and points ``PHISHGUARD_THREAT_FEED`` at it; supported
formats:

- plain text — one domain or URL per line, ``#`` comments allowed;
- CSV — a header naming a ``url``/``domain``/``host``/``indicator``
  column, or the first URL/domain-looking cell per row;
- URLhaus-style CSV — ``#`` comment preamble, then quoted columns with a
  ``url`` column (as in the URLhaus ``csv_recent`` export).

Indicators are normalised to registrable domains plus full URLs so the
agent can distinguish an exact-URL hit from a domain or subdomain hit.
"""

from __future__ import annotations

import csv
import io
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

ENV_VAR = "PHISHGUARD_THREAT_FEED"
_MULTI_SUFFIXES = {
    "gov.ae", "ac.ae", "sch.ae", "org.ae", "mil.ae", "net.ae", "co.ae",
    "co.uk", "org.uk", "com.au", "com.br", "co.in", "com.sa", "com.eg",
}
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_URL_COLUMNS = {"url", "domain", "host", "hostname", "indicator", "ioc"}


def registrable_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def normalise_url(raw: str) -> str:
    """Canonical form for exact-URL matching (both sides use this)."""
    parsed = urlparse(raw.strip())
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    scheme = (parsed.scheme or "https").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = host
    if port and port not in (80, 443):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    result = f"{scheme}://{netloc}{path}"
    if parsed.query:
        result += f"?{parsed.query}"
    return result


@dataclass(slots=True)
class ThreatFeed:
    domains: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    source: str = ""
    entries: int = 0
    error: str = ""

    def match(self, raw_url: str) -> tuple[str, int] | None:
        """Return (match_kind, points) for a URL, or ``None``.

        Exact URL = 60, listed domain (or its registrable domain) = 50,
        subdomain of a listed host = 45.
        """
        host = (urlparse(raw_url if "://" in raw_url
                         else f"https://{raw_url}").hostname or "").lower()
        if not host:
            return None
        if normalise_url(raw_url if "://" in raw_url
                         else f"https://{raw_url}") in self.urls:
            return ("exact_url", 60)
        if host in self.domains:
            return ("domain", 50)
        if registrable_domain(host) in self.domains or any(
                host.endswith(f".{domain}") for domain in self.domains):
            return ("subdomain", 45)
        return None


def _add_indicator(feed: ThreatFeed, value: str) -> None:
    value = value.strip().strip('"').strip()
    if not value or value.startswith("#"):
        return
    if "://" in value:
        host = (urlparse(value).hostname or "").lower()
        if host:
            feed.urls.add(normalise_url(value))
            feed.domains.add(registrable_domain(host))
            feed.entries += 1
        return
    host = value.lower().split("/")[0].split(":")[0].strip(".")
    if _DOMAIN_RE.match(host):
        # Keep the listed host itself (may be a subdomain) and its
        # registrable domain, so both match kinds can fire correctly.
        feed.domains.add(host)
        feed.entries += 1


def parse_feed_text(text: str, source: str = "") -> ThreatFeed:
    """Parse txt / CSV / URLhaus-CSV content into a :class:`ThreatFeed`."""
    feed = ThreatFeed(source=source)
    lines = [line for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        return feed

    if "," in lines[0]:
        rows = list(csv.reader(io.StringIO("\n".join(lines))))
        header = [cell.strip().strip('"').lower() for cell in rows[0]]
        column = next((i for i, name in enumerate(header)
                       if name in _URL_COLUMNS), None)
        data_rows = rows[1:] if column is not None else rows
        for row in data_rows:
            if column is not None:
                if column < len(row):
                    _add_indicator(feed, row[column])
            else:
                for cell in row:
                    before = feed.entries
                    _add_indicator(feed, cell)
                    if feed.entries > before:
                        break
        return feed

    for line in lines:
        _add_indicator(feed, line.split()[0])
    return feed


def load_feed(path: str | Path) -> ThreatFeed:
    """Load a feed file. Failures return a feed with ``error`` set."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ThreatFeed(source=str(path),
                          error=f"feed unreadable: {type(exc).__name__}")
    return parse_feed_text(text, source=str(path))


_cache: dict[tuple[str, float], ThreatFeed] = {}


def configured_feed() -> ThreatFeed | None:
    """Feed from ``PHISHGUARD_THREAT_FEED`` (cached by path + mtime)."""
    path = os.environ.get(ENV_VAR, "").strip()
    if not path:
        return None
    try:
        mtime = Path(path).stat().st_mtime
    except OSError:
        return ThreatFeed(source=path, error="feed file not found")
    key = (path, mtime)
    if key not in _cache:
        _cache.clear()
        _cache[key] = load_feed(path)
    return _cache[key]


def clear_cache() -> None:
    _cache.clear()
