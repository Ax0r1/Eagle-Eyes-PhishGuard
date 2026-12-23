"""Orchestrator + consensus.

Deterministic agents always run. LLM analysts are an additional opinion,
never the sole decision-maker:

- ``auto``     both keys -> parallel consensus; one key -> that provider;
               no keys -> deterministic no-API mode.
- ``parallel`` run every configured provider at once and reconcile.
- ``fallback`` try providers in order until one answers.
- ``openai`` / ``claude``  force a single provider.
- ``off``      deterministic only.

When both models answer and agree, confidence rises. When they disagree,
the deterministic evidence score anchors the result instead of picking a
winner at random.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime

from .agents import DETERMINISTIC_AGENTS, extract_urls
from .attachment_intel import attachment_intel_agent
from .bec import bec_agent
from .identity_intel import identity_agent
from .malware_scan import malware_agent
from .visual_intel import visual_agent
from .voice_intel import voice_agent

ALL_AGENTS = DETERMINISTIC_AGENTS + (bec_agent, attachment_intel_agent, identity_agent, voice_agent, visual_agent, malware_agent)
from .config import Settings
from .event_model import event_from_request
from .providers import AnthropicAnalyst, OpenAIAnalyst, safe_analyse
from .redaction import redact
from .schemas import (
    Action,
    AgentResult,
    AnalysisReport,
    AnalysisRequest,
    EngineStatus,
    Evidence,
    LLMOpinion,
    Verdict,
    severity_for_score,
)

_SKIP_NOTE_HINTS = (
    "no url supplied", "no email metadata", "no message text",
    "no attachments", "no threat-intel feed configured",
    "no recruitment context", "network checks off", "deep scan off",
    "no domain to inspect", "no url to deep-scan",
    "no phone number supplied", "no qr payload supplied",
)


def _verdict_for(score: int) -> Verdict:
    if score >= 65:
        return Verdict.PHISHING
    if score >= 35:
        return Verdict.SUSPICIOUS
    return Verdict.BENIGN


def _action_for(verdict: Verdict) -> Action:
    return {
        Verdict.PHISHING: Action.QUARANTINE,
        Verdict.SUSPICIOUS: Action.WARN,
        Verdict.BENIGN: Action.ALLOW,
        Verdict.UNKNOWN: Action.WARN,
    }[verdict]


class Orchestrator:
    def __init__(self, settings: Settings | None = None,
                 analysts: dict | None = None):
        self.settings = settings or Settings.from_env()
        # Injectable for tests; normally built from the environment.
        self._analysts = analysts

    # -- provider selection ------------------------------------------------ #
    def _build_analysts(self) -> dict:
        if self._analysts is not None:
            return self._analysts
        built = {}
        if self.settings.openai.configured:
            built["openai"] = OpenAIAnalyst(
                self.settings.openai, self.settings.timeout_seconds)
        if self.settings.anthropic.configured:
            built["anthropic"] = AnthropicAnalyst(
                self.settings.anthropic, self.settings.timeout_seconds)
        return built

    def _select(self, analysts: dict) -> tuple[list[str], str]:
        mode = self.settings.llm_mode
        available = [name for name in ("openai", "anthropic") if name in analysts]
        if mode == "off" or not available:
            return [], "off" if mode == "off" else "no-api"
        if mode == "openai":
            return (["openai"] if "openai" in analysts else []), "openai"
        if mode in ("claude", "anthropic"):
            return (["anthropic"] if "anthropic" in analysts else []), "claude"
        if mode == "fallback":
            return available, "fallback"
        # auto / parallel: both configured -> run both at once.
        return available, "parallel" if len(available) > 1 else available[0]

    def _run_llms(self, req: AnalysisRequest,
                  agents: list[AgentResult]) -> tuple[list[LLMOpinion], str]:
        if not req.use_llm:
            return [], "off"
        analysts = self._build_analysts()
        selected, mode_label = self._select(analysts)
        if not selected:
            return [], mode_label

        evidence_summary = "\n".join(
            f"- [{e.agent}] {e.title}: {e.detail} (+{e.points})"
            for agent in agents for e in agent.evidence
        )
        message = redact(
            "\n".join(filter(None, [
                f"Subject: {req.subject}" if req.subject else "",
                f"URL: {req.url}" if req.url else "",
                req.text or "",
                req.image_text or "",
            ]))
        )

        if mode_label == "fallback":
            opinions: list[LLMOpinion] = []
            for name in selected:
                opinion = safe_analyse(analysts[name], evidence_summary, message)
                opinions.append(opinion)
                if opinion.error is None:
                    break
            return opinions, mode_label

        # Parallel (or single): independent opinions, collected together.
        with ThreadPoolExecutor(max_workers=len(selected)) as pool:
            opinions = list(pool.map(
                lambda name: safe_analyse(analysts[name], evidence_summary, message),
                selected,
            ))
        return opinions, mode_label

    # -- main entry point --------------------------------------------------- #
    def analyse(self, req: AnalysisRequest) -> AnalysisReport:
        req.validate()
        event = event_from_request(req)
        req = self._merge_qr_payload(req)
        agents: list[AgentResult] = []
        engine_status: list[EngineStatus] = []
        for agent in ALL_AGENTS:
            name = getattr(agent, "__name__", "agent").removesuffix("_agent")
            try:
                result = agent(req)
            except Exception as exc:  # noqa: BLE001 - never crash analysis
                result = AgentResult(agent=name, score=0, confidence=0.0,
                                     notes=[f"Engine failed: {exc}"])
                engine_status.append(EngineStatus(
                    name=result.agent, status="failed", evidence_count=0,
                    detail=str(exc)[:200]))
                agents.append(result)
                continue
            notes = " ".join(result.notes).lower()
            skipped = (not result.evidence
                       and any(hint in notes for hint in _SKIP_NOTE_HINTS))
            engine_status.append(EngineStatus(
                name=result.agent,
                status="skipped" if skipped else "ok",
                evidence_count=len(result.evidence),
                detail=result.notes[0][:200] if skipped and result.notes else "",
            ))
            agents.append(result)
        _by_code: dict[str, Evidence] = {}
        for agent in agents:
            for e in agent.evidence:
                key = "macro_document" if e.code in ("macro_document", "macro_enabled_document") else f"{e.agent}:{e.code}:{e.detail}"
                if key not in _by_code or e.points > _by_code[key].points:
                    _by_code[key] = e
        evidence = sorted(
            _by_code.values(),
            key=lambda e: e.points, reverse=True,
        )
        deterministic_score = max(0, min(100, sum(e.points for e in evidence)))

        opinions, mode_label = self._run_llms(req, agents)
        usable = [o for o in opinions if o.error is None]

        if usable:
            llm_score = sum(o.score * max(o.confidence, 0.1) for o in usable) / sum(
                max(o.confidence, 0.1) for o in usable)
            # Deterministic evidence keeps the larger share of the decision.
            final_score = round(0.6 * deterministic_score + 0.4 * llm_score)
            agreement = (
                len({o.verdict for o in usable}) == 1 if len(usable) > 1 else None
            )
            confidence = 0.65 + (0.2 if agreement else 0.0) + (
                0.1 if evidence else 0.0)
        else:
            final_score = deterministic_score
            confidence = 0.75 if evidence else 0.5

        verdict = _verdict_for(final_score)
        summary = self._summarise(verdict, final_score, evidence, usable, mode_label)
        for opinion in opinions:
            engine_status.append(EngineStatus(
                name=f"llm:{opinion.provider}",
                status="failed" if opinion.error else "ok",
                evidence_count=len(opinion.reasons),
                detail=(opinion.error or "")[:200]))
        if not opinions:
            engine_status.append(EngineStatus(
                name="llm", status="skipped", evidence_count=0,
                detail=f"LLM mode: {mode_label}"))
        return AnalysisReport(
            verdict=verdict,
            score=final_score,
            confidence=min(confidence, 0.97),
            recommended_action=(
                Action.WARN
                if verdict == Verdict.BENIGN and any(
                    e.agent == "phone" for e in evidence)
                else _action_for(verdict)),
            summary=summary,
            evidence=evidence,
            agents=agents,
            llm_opinions=opinions,
            llm_mode=mode_label,
            indicators={"urls": extract_urls(req),
                        "phone_number": req.phone_number,
                        "qr_payload": bool(req.qr_payload),
                        **event.indicators.to_dict()},
            severity=severity_for_score(final_score).value,
            missing_information=self._missing_information(req, engine_status),
            engine_status=engine_status,
            analysis_timestamp=datetime.now(UTC).isoformat(),
            source_reliability=event.source_reliability,
            event_id=event.id,
            channel=event.channel.value,
        )

    @staticmethod
    def _missing_information(req: AnalysisRequest,
                             engine_status: list[EngineStatus]) -> list[str]:
        missing = []
        if not req.url and not req.qr_payload:
            missing.append("No URL supplied; link destination not assessed.")
        if not (req.text or req.image_text):
            missing.append("No message text supplied; social-engineering "
                           "content not assessed.")
        if not (req.sender or req.email_headers):
            missing.append("No sender or email headers; authentication "
                           "(SPF/DKIM/DMARC) not assessed.")
        if not req.network_checks:
            missing.append("Network checks off; DNS/TLS/domain age unknown.")
        if not req.deep_scan:
            missing.append("Deep scan off; landing-page behaviour unknown.")
        for status in engine_status:
            if status.status == "failed":
                missing.append(f"Engine '{status.name}' failed: "
                               f"{status.detail}")
        return missing

    @staticmethod
    def _merge_qr_payload(req: AnalysisRequest) -> AnalysisRequest:
        """Route a decoded QR payload through the URL/text pipeline."""
        payload = (req.qr_payload or "").strip()
        if not payload:
            return req
        if re.match(r"https?://", payload, re.IGNORECASE) and not req.url:
            return replace(req, url=payload)
        if payload not in (req.text or ""):
            return replace(req, text=((req.text or "") + "\n" + payload).strip())
        return req

    @staticmethod
    def _summarise(verdict, score, evidence, usable, mode_label) -> str:
        top = "; ".join(e.title for e in evidence[:3]) or "no strong signals"
        llm_part = (
            f" LLM mode: {mode_label} "
            f"({', '.join(o.provider + '=' + o.verdict.value for o in usable)})."
            if usable else f" LLM mode: {mode_label}."
        )
        return (
            f"{verdict.value.capitalize()} (risk {score}/100). "
            f"Strongest signals: {top}.{llm_part}"
        )
