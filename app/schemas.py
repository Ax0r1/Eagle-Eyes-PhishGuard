"""Shared, auditable contracts for every Eagle-Eyes-PhishGuard agent."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    LOW = "LOW"
    GUARDED = "GUARDED"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def severity_for_score(score: int) -> Severity:
    """Risk band, independent of confidence in the verdict."""
    if score >= 85:
        return Severity.CRITICAL
    if score >= 65:
        return Severity.HIGH
    if score >= 35:
        return Severity.MEDIUM
    if score >= 15:
        return Severity.GUARDED
    return Severity.LOW


@dataclass(slots=True)
class EngineStatus:
    """Honest per-engine outcome: ok / skipped / failed."""

    name: str
    status: str  # "ok" | "skipped" | "failed"
    evidence_count: int = 0
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Action(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    QUARANTINE = "quarantine"
    REPORT = "report"


@dataclass(slots=True)
class Evidence:
    """One explainable signal. ``points`` is its deterministic score weight."""

    code: str
    title: str
    detail: str
    points: int
    agent: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AgentResult:
    agent: str
    score: int
    confidence: float
    evidence: list[Evidence] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass(slots=True)
class AnalysisRequest:
    """Input accepted by the orchestrator and the HTTP API.

    All fields are optional individually, but at least one of ``url``,
    ``text``, ``email_headers`` or ``attachments`` must be supplied.
    """

    url: str | None = None
    text: str | None = None
    image_text: str | None = None  # OCR text extracted from a screenshot
    image_base64: str | None = None  # screenshot bytes, base64 (visual intel)
    phone_number: str | None = None  # caller/sender number to check
    qr_payload: str | None = None  # decoded QR-code payload (quishing)
    subject: str | None = None
    sender: str | None = None
    reply_to: str | None = None
    email_headers: dict[str, str] = field(default_factory=dict)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    language: str = "en"
    use_llm: bool = True
    # Opt-in live DNS/TLS/RDAP domain checks (never fetches the page).
    network_checks: bool = False
    # Opt-in SSRF-safe sandbox fetch + HTML form inspection of the URL.
    deep_scan: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AnalysisRequest:
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})

    def validate(self) -> None:
        if not any(
            [self.url, self.text, self.image_text, self.image_base64, self.phone_number,
             self.qr_payload, self.email_headers, self.attachments]
        ):
            raise ValueError(
                "Provide at least one of: url, text, image_text, "
                "phone_number, qr_payload, email_headers, attachments"
            )
        if self.url and len(self.url) > 4096:
            raise ValueError("url is too long")
        if self.text and len(self.text) > 100_000:
            raise ValueError("text is too long")


@dataclass(slots=True)
class LLMOpinion:
    provider: str
    model: str
    verdict: Verdict
    score: int
    confidence: float
    reasons: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        return data


@dataclass(slots=True)
class AnalysisReport:
    verdict: Verdict
    score: int
    confidence: float
    recommended_action: Action
    summary: str
    evidence: list[Evidence]
    agents: list[AgentResult]
    llm_opinions: list[LLMOpinion]
    llm_mode: str
    indicators: dict[str, Any] = field(default_factory=dict)
    # v4 risk-engine fields (additive; older consumers ignore them).
    severity: str = ""
    missing_information: list[str] = field(default_factory=list)
    engine_status: list[EngineStatus] = field(default_factory=list)
    analysis_timestamp: str = ""
    source_reliability: float = 0.5
    event_id: str = ""
    channel: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "score": self.score,
            "confidence": round(self.confidence, 3),
            "recommended_action": self.recommended_action.value,
            "summary": self.summary,
            "evidence": [e.to_dict() for e in self.evidence],
            "agents": [a.to_dict() for a in self.agents],
            "llm_opinions": [o.to_dict() for o in self.llm_opinions],
            "llm_mode": self.llm_mode,
            "indicators": self.indicators,
            "severity": self.severity or severity_for_score(self.score).value,
            "confidence_score": round(self.confidence, 3),
            "missing_information": list(self.missing_information),
            "engine_status": [e.to_dict() for e in self.engine_status],
            "analysis_timestamp": self.analysis_timestamp,
            "source_reliability": round(self.source_reliability, 3),
            "event_id": self.event_id,
            "channel": self.channel,
        }
