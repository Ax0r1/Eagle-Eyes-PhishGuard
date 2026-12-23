"""Privacy redaction applied before anything leaves the machine.

The deterministic agents see the original input locally. Only the redacted
copy below is ever sent to an LLM provider.
"""

from __future__ import annotations

import re

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # API keys / bearer tokens / long secrets
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,})\b"), "[REDACTED_KEY]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|otp|pin|secret|token)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    # Payment cards (13-19 digits, optionally grouped)
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_CARD]"),
    # Email addresses: keep the domain (useful signal), hide the local part
    (re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"), r"[user]@\1"),
    # Phone-like numbers
    (re.compile(r"(?<!\w)\+?\d[\d\s()-]{7,}\d(?!\w)"), "[REDACTED_PHONE]"),
]


def redact(text: str | None) -> str:
    if not text:
        return ""
    out = text
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out
