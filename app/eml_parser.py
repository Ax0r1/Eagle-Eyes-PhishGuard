"""Parse ``.eml`` messages into an :class:`AnalysisRequest`.

Static and defensive: attachments are fingerprinted (name, size, type,
SHA-256) but never saved, extracted or executed, and HTML bodies are
reduced to text without loading any remote resource.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

from .schemas import AnalysisRequest

MAX_EML_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_BODY_CHARS = 100_000
MAX_ATTACHMENTS = 20

_HEADER_NAMES = (
    "From", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID",
    "Authentication-Results", "Received-SPF", "DKIM-Signature",
)


def _header(msg: EmailMessage, name: str) -> str | None:
    value = msg[name]
    return str(value).strip() if value is not None else None


def _html_to_text(html: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    # Keep link destinations visible to the URL agent.
    hrefs = re.findall(r"""href\s*=\s*["'](https?://[^"']+)["']""", html,
                       flags=re.IGNORECASE)
    if hrefs:
        text += "\n" + "\n".join(hrefs)
    return re.sub(r"[ \t]+", " ", text)


def _part_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
    except (LookupError, ValueError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", "replace")
    return content if isinstance(content, str) else ""


def parse_eml(data: bytes, *, use_llm: bool = True,
              network_checks: bool = False) -> AnalysisRequest:
    """Turn raw ``.eml`` bytes into an analysis request.

    Raises ``ValueError`` for empty or oversized input; malformed headers
    degrade gracefully instead of crashing.
    """
    if not data:
        raise ValueError("empty .eml input")
    if len(data) > MAX_EML_BYTES:
        raise ValueError(
            f".eml input too large: {len(data)} bytes (cap {MAX_EML_BYTES})")

    msg = BytesParser(policy=policy.default).parsebytes(data)

    headers: dict[str, str] = {}
    for name in _HEADER_NAMES:
        values = [str(v).strip() for v in msg.get_all(name, [])]
        if values:
            # Authentication-Results may repeat; keep every verdict.
            headers[name] = "; ".join(values)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        if filename or disposition == "attachment":
            if len(attachments) >= MAX_ATTACHMENTS:
                continue
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or "unnamed",
                "content_type": part.get_content_type(),
                "size": len(payload),
                # Fingerprint only — bytes are discarded, never saved/run.
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
            continue
        if part.get_content_type() == "text/plain":
            plain_parts.append(_part_text(part))
        elif part.get_content_type() == "text/html":
            html_parts.append(_html_to_text(_part_text(part)))

    body = "\n".join(plain_parts).strip() or "\n".join(html_parts).strip()

    return AnalysisRequest(
        text=body[:MAX_BODY_CHARS] or None,
        subject=_header(msg, "Subject"),
        sender=_header(msg, "From"),
        reply_to=_header(msg, "Reply-To"),
        email_headers=headers,
        attachments=attachments,
        use_llm=use_llm,
        network_checks=network_checks,
    )


def parse_eml_file(path: str | Path, **kwargs) -> AnalysisRequest:
    """Read a ``.eml`` file (size-capped) and parse it."""
    file_path = Path(path)
    if file_path.stat().st_size > MAX_EML_BYTES:
        raise ValueError(f".eml file too large (cap {MAX_EML_BYTES} bytes)")
    return parse_eml(file_path.read_bytes(), **kwargs)
