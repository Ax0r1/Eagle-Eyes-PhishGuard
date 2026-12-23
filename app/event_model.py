"""Common security-event model (v4).

Every ingestion channel — email, SMS, URL, QR, screenshot, document,
archive, phone, browser, voice — is normalised into one
:class:`SecurityEvent` so cross-channel correlation (threat graph,
campaign clustering) works on a single shape instead of per-channel
payloads.

Privacy: the stored ``summary`` is redacted, and indicator values that
identify a person (email local-parts, phone numbers) are kept only in
the form needed for correlation; callers persisting events must still
run them through the case store's redaction.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from .redaction import redact
from .schemas import AnalysisRequest

URL_RE = re.compile(r"https?://[^\s<>'\")\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s()-]{6,}\d(?!\w)")
HASH_RE = re.compile(
    r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


class Channel(str, Enum):
    EMAIL = "email"
    SMS = "sms"
    URL = "url"
    QR = "qr"
    IMAGE = "image"
    DOCUMENT = "document"
    ARCHIVE = "archive"
    PHONE = "phone"
    BROWSER = "browser"
    VOICE = "voice"
    OTHER = "other"


_ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img")
_DOCUMENT_EXTS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
                  ".pptx", ".rtf", ".html", ".htm")


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    multi = {"gov.ae", "ac.ae", "co.uk", "org.uk", "com.au", "co.in",
             "com.sa", "com.eg"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in multi:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))


@dataclass(slots=True)
class Indicators:
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    brands: list[str] = field(default_factory=list)
    qr_payloads: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def is_empty(self) -> bool:
        return not any(asdict(self).values())


@dataclass(slots=True)
class SecurityEvent:
    """One normalised, correlatable security event."""

    channel: Channel
    indicators: Indicators = field(default_factory=Indicators)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat())
    source: str = "api"
    # 0..1 — how much the submitting source itself is trusted. This is
    # about provenance, never about the verdict.
    source_reliability: float = 0.5
    summary: str = ""  # redacted, human-readable
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["channel"] = self.channel.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEvent:
        indicators = Indicators(**{
            k: v for k, v in (data.get("indicators") or {}).items()
            if k in Indicators.__dataclass_fields__  # type: ignore[attr-defined]
        })
        return cls(
            channel=Channel(data.get("channel", "other")),
            indicators=indicators,
            id=str(data.get("id") or uuid.uuid4().hex),
            timestamp=str(data.get("timestamp")
                          or datetime.now(UTC).isoformat()),
            source=str(data.get("source", "api")),
            source_reliability=float(data.get("source_reliability", 0.5)),
            summary=str(data.get("summary", "")),
            metadata=dict(data.get("metadata") or {}),
        )


def infer_channel(req: AnalysisRequest) -> Channel:
    if req.qr_payload:
        return Channel.QR
    if req.sender or req.subject or req.email_headers:
        return Channel.EMAIL
    if req.image_text:
        return Channel.IMAGE
    if req.attachments:
        names = " ".join(
            str(a.get("filename", "")).lower() for a in req.attachments)
        if any(ext in names for ext in _ARCHIVE_EXTS):
            return Channel.ARCHIVE
        if any(ext in names for ext in _DOCUMENT_EXTS):
            return Channel.DOCUMENT
        return Channel.DOCUMENT
    if req.phone_number and not (req.url or req.text):
        return Channel.PHONE
    if req.url and not req.text:
        return Channel.URL
    if req.text:
        return Channel.SMS
    return Channel.OTHER


def extract_indicators(req: AnalysisRequest) -> Indicators:
    from .agents import _claimed_brands, extract_urls

    text_blob = "\n".join(filter(None, [
        req.subject, req.sender, req.reply_to, req.text, req.image_text,
        req.qr_payload,
    ]))
    urls = extract_urls(req)
    if req.qr_payload and URL_RE.fullmatch(req.qr_payload.strip()):
        urls = _dedupe(urls + [req.qr_payload.strip()])
    domains, ips = [], []
    for url in urls:
        try:
            host = (urlparse(url).hostname or "").lower()
        except ValueError:
            continue  # defanged/malformed URL text must never crash analysis
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            ips.append(host)
        except ValueError:
            domains.append(_registrable(host))
    for candidate in IP_RE.findall(text_blob):
        try:
            ipaddress.ip_address(candidate)
            ips.append(candidate)
        except ValueError:
            continue
    emails = [e.lower() for e in EMAIL_RE.findall(text_blob)]
    for address in (req.sender, req.reply_to):
        if address:
            emails.extend(e.lower() for e in EMAIL_RE.findall(address))
    for email in emails:
        domains.append(_registrable(email.split("@", 1)[1]))
    phones = []
    if req.phone_number:
        phones.append(re.sub(r"[^\d+]", "", req.phone_number))
    hashes = [h.lower() for h in HASH_RE.findall(text_blob)]
    for attachment in req.attachments or []:
        for key in ("sha256", "sha1", "md5", "hash"):
            value = attachment.get(key)
            if isinstance(value, str) and HASH_RE.fullmatch(value.strip()):
                hashes.append(value.strip().lower())
    brands = _claimed_brands(text_blob + " " + " ".join(urls))
    return Indicators(
        urls=_dedupe(urls),
        domains=_dedupe(domains),
        ips=_dedupe(ips),
        emails=_dedupe(emails),
        phones=_dedupe(phones),
        hashes=_dedupe(hashes),
        brands=_dedupe(brands),
        qr_payloads=[req.qr_payload] if req.qr_payload else [],
    )


def event_from_request(
    req: AnalysisRequest,
    channel: Channel | str | None = None,
    source: str = "api",
    source_reliability: float = 0.5,
) -> SecurityEvent:
    """Build a SecurityEvent from an AnalysisRequest (redacted summary)."""
    resolved = (Channel(channel) if isinstance(channel, str)
                else channel or infer_channel(req))
    indicators = extract_indicators(req)
    summary_source = " ".join(filter(None, [
        req.subject, req.url, (req.text or "")[:300],
        (req.image_text or "")[:200], req.qr_payload,
    ]))
    fingerprint = hashlib.sha256(
        "|".join(sorted(indicators.domains + indicators.phones
                        + indicators.hashes)).encode()).hexdigest()[:16]
    return SecurityEvent(
        channel=resolved,
        indicators=indicators,
        source=source,
        source_reliability=max(0.0, min(1.0, source_reliability)),
        summary=redact(summary_source)[:500],
        metadata={
            "language": req.language,
            "attachment_count": len(req.attachments or []),
            "indicator_fingerprint": fingerprint,
        },
    )
