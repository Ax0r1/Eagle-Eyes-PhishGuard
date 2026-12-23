"""FastAPI entry point. The core also works without FastAPI via the CLI."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Settings
from .eml_parser import parse_eml
from .orchestrator import Orchestrator
from .schemas import AnalysisRequest

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(
    title="Eagle-Eyes-PhishGuard",
    description="Defensive multi-agent anti-phishing analysis. "
                "Bring your own OpenAI and/or Claude key.",
    version="1.0.0",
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
    network_checks: bool = False


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Bilingual (Arabic/English) web dashboard."""
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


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
    # Forward only fields the core request contract understands, so API
    # additions (e.g. network_checks) never break older cores.
    data = payload.model_dump()
    allowed = set(AnalysisRequest.__dataclass_fields__)
    request = AnalysisRequest(**{k: v for k, v in data.items() if k in allowed})
    try:
        report = Orchestrator().analyse(request)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return report.to_dict()


@app.post("/v1/analyse/eml")
async def analyse_eml(file: Annotated[UploadFile, File()],
                      use_llm: bool = True,
                      network_checks: bool = False) -> dict:
    """Analyse an uploaded .eml file. Attachments are fingerprinted
    (metadata only), never saved or executed."""
    raw = await file.read()
    try:
        request = parse_eml(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    request.use_llm = use_llm
    request.network_checks = network_checks
    return Orchestrator().analyse(request).to_dict()
