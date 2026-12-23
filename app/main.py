"""FastAPI entry point. The core also works without FastAPI via the CLI."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .config import Settings
from .orchestrator import Orchestrator
from .schemas import AnalysisRequest

app = FastAPI(
    title="Eagle-Eyes-PhishGuard",
    description="Defensive multi-agent anti-phishing analysis. "
                "Bring your own OpenAI and/or Claude key.",
    version="0.2.0",
)


class AnalyseIn(BaseModel):
    url: str | None = None
    text: str | None = None
    image_text: str | None = None
    subject: str | None = None
    sender: str | None = None
    reply_to: str | None = None
    email_headers: dict[str, str] = Field(default_factory=dict)
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    language: str = "en"
    use_llm: bool = True


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "Eagle-Eyes-PhishGuard"}


@app.get("/v1/providers/status")
def providers_status() -> dict:
    """Which providers are configured. Never returns key material."""
    return Settings.from_env().public_status()


@app.post("/v1/analyse")
@app.post("/v1/analyze")
def analyse(payload: AnalyseIn) -> dict:
    request = AnalysisRequest(**payload.model_dump())
    try:
        report = Orchestrator().analyse(request)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return report.to_dict()
