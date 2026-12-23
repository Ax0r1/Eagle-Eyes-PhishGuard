"""FastAPI entry point. The core also works without FastAPI via the CLI."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import integrations as integrations_mod
from . import security
from .cases import CaseStore
from .feedback import FeedbackStore
from .config import Settings
from .eml_parser import parse_eml
from .orchestrator import Orchestrator
from .report_export import evidence_csv, render_html_report, stix_bundle
from .schemas import AnalysisRequest

STATIC_DIR = Path(__file__).parent / "static"


# -- security: auth roles, rate limiting, headers, audit ----------------- #
def require_role(minimum: str):
    """Dependency factory. Open when PHISHGUARD_API_KEYS is unset."""
    def _check(x_api_key: str | None = Header(default=None)) -> str:
        role = security.authenticate(x_api_key)
        if role is None:
            raise HTTPException(status_code=401, detail="invalid or missing API key")
        if not security.role_allows(role, minimum):
            raise HTTPException(status_code=403, detail=f"requires {minimum} role")
        return role
    return _check


viewer = Depends(require_role("viewer"))
analyst = Depends(require_role("analyst"))
admin = Depends(require_role("admin"))

app = FastAPI(
    title="Eagle-Eyes-PhishGuard",
    description="Defensive multi-agent anti-phishing analysis. "
                "Bring your own OpenAI and/or Claude key.",
    version="4.0.0",
)


class AnalyseIn(BaseModel):
    url: str | None = None
    text: str | None = None
    image_text: str | None = None
    phone_number: str | None = None
    qr_payload: str | None = None
    subject: str | None = None
    sender: str | None = None
    reply_to: str | None = None
    email_headers: dict[str, str] = Field(default_factory=dict)
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    phone_number: str | None = None
    qr_payload: str | None = None
    language: str = "en"
    use_llm: bool = True
    network_checks: bool = False
    deep_scan: bool = False


# -- case history -------------------------------------------------------- #
_stores: dict[str, CaseStore] = {}


def get_store() -> CaseStore:
    """Case store for the configured DB path (cached per path)."""
    import os

    path = os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db")
    if path not in _stores:
        _stores[path] = CaseStore(path)
    return _stores[path]


def _request_summary(request: AnalysisRequest, kind: str) -> dict:
    # Deliberately no message body: enough to identify the case, and the
    # store redacts everything again before writing.
    return {
        "input_kind": kind,
        "url": request.url,
        "subject": request.subject,
        "sender": request.sender,
        "has_text": bool(request.text),
        "has_image_text": bool(request.image_text),
        "attachments": len(request.attachments or []),
    }


def _save_case(report: dict, request: AnalysisRequest, kind: str) -> dict:
    try:
        report["case_id"] = get_store().save_case(
            report, _request_summary(request, kind))
    except Exception:  # noqa: BLE001 - history must never break analysis
        report["case_id"] = None
    return report


def _get_case_or_404(case_id: int) -> dict:
    case = get_store().get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="case not found")
    return case


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Bilingual (Arabic/English) web dashboard."""
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if request.url.path != "/health":
        identity = request.headers.get("x-api-key") or (
            request.client.host if request.client else "unknown")
        if not security.get_limiter().allow(identity):
            return JSONResponse({"detail": "rate limit exceeded"},
                                status_code=429,
                                headers=security.SECURITY_HEADERS)
    response = await call_next(request)
    for name, value in security.SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "Eagle-Eyes-PhishGuard"}


@app.get("/v1/providers/status")
def providers_status(_role: str = viewer) -> dict:
    """Which providers are configured. Never returns key material."""
    return Settings.from_env().public_status()


@app.post("/v1/analyse")
@app.post("/v1/analyze")
def analyse(payload: AnalyseIn, role: str = analyst) -> dict:
    # Forward only fields the core request contract understands, so API
    # additions (e.g. network_checks) never break older cores.
    data = payload.model_dump()
    allowed = set(AnalysisRequest.__dataclass_fields__)
    request = AnalysisRequest(**{k: v for k, v in data.items() if k in allowed})
    try:
        report = Orchestrator().analyse(request)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    kind = ("url" if request.url else "email" if request.sender
            else "screenshot" if request.image_text else "message")
    result = _save_case(report.to_dict(), request, kind)
    security.audit("analyse", role, {
        "kind": kind, "case_id": result.get("case_id"),
        "verdict": result.get("verdict"), "score": result.get("score"),
        "url": request.url, "sender": request.sender})
    return result


@app.post("/v1/analyse/eml")
async def analyse_eml(file: Annotated[UploadFile, File()],
                      use_llm: bool = True,
                      network_checks: bool = False,
                      deep_scan: bool = False,
                      role: str = analyst) -> dict:
    """Analyse an uploaded .eml file. Attachments are fingerprinted
    (metadata only), never saved or executed."""
    raw = await file.read()
    try:
        request = parse_eml(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    request.use_llm = use_llm
    request.network_checks = network_checks
    if hasattr(request, "deep_scan"):
        request.deep_scan = deep_scan
    report = Orchestrator().analyse(request)
    result = _save_case(report.to_dict(), request, "eml")
    security.audit("analyse_eml", role, {
        "case_id": result.get("case_id"), "verdict": result.get("verdict"),
        "score": result.get("score"), "sender": request.sender})
    return result


@app.get("/v1/cases")
def list_cases(limit: int = Query(50, ge=1, le=500),
               verdict: str | None = None, _role: str = viewer) -> dict:
    return {"cases": get_store().list_cases(limit=limit, verdict=verdict)}


@app.get("/v1/graph")
def threat_graph(limit: int = Query(500, ge=1, le=5000)) -> dict:
    """Threat-graph nodes/edges from stored cases."""
    return get_store().graph().export(limit=limit)


@app.get("/v1/campaigns")
def campaigns(window_days: int = Query(30, ge=1, le=365),
              min_cases: int = Query(2, ge=2, le=100)) -> dict:
    """Candidate campaigns: cases sharing strong indicators."""
    return {"campaigns": get_store().graph().campaigns(
        window_days=window_days, min_cases=min_cases)}


@app.get("/v1/stats")
def case_stats(_role: str = viewer) -> dict:
    return get_store().stats()


@app.get("/v1/cases/{case_id}")
def get_case(case_id: int, _role: str = viewer) -> dict:
    return _get_case_or_404(case_id)


@app.delete("/v1/cases/{case_id}")
def delete_case(case_id: int, role: str = admin) -> dict:
    if not get_store().delete_case(case_id):
        raise HTTPException(status_code=404, detail="case not found")
    security.audit("case_delete", role, {"case_id": case_id})
    return {"deleted": case_id}


@app.get("/v1/cases/{case_id}/report.html")
def case_report_html(case_id: int, lang: str = "en", _role: str = viewer) -> HTMLResponse:
    case = _get_case_or_404(case_id)
    return HTMLResponse(
        render_html_report(case["report"], case=case,
                           lang="ar" if lang == "ar" else "en"),
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}.html"'},
    )


@app.get("/v1/cases/{case_id}/stix.json")
def case_stix(case_id: int, _role: str = viewer) -> JSONResponse:
    case = _get_case_or_404(case_id)
    return JSONResponse(
        stix_bundle(case["report"], case=case),
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}-stix.json"'},
    )


@app.get("/v1/cases/{case_id}/evidence.csv")
def case_evidence_csv(case_id: int, _role: str = viewer) -> Response:
    case = _get_case_or_404(case_id)
    return Response(
        evidence_csv(case["report"]),
        media_type="text/csv",
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}-evidence.csv"'},
    )


# -- v4: integrations + analyst feedback --------------------------------- #
_feedback_stores: dict[str, FeedbackStore] = {}


def get_feedback_store() -> FeedbackStore:
    import os

    path = os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db")
    if path not in _feedback_stores:
        _feedback_stores[path] = FeedbackStore(path)
    return _feedback_stores[path]


@app.get("/v1/integrations/status")
def integrations_status(_role: str = viewer) -> dict:
    """Configured/unconfigured per provider. Never returns key material."""
    return integrations_mod.integrations_status()


@app.post("/v1/integrations/lookup")
def integrations_lookup(payload: dict, role: str = analyst) -> dict:
    url = str(payload.get("url") or "")
    if not url:
        raise HTTPException(status_code=422, detail="url is required")
    results = integrations_mod.lookup_all(url)
    security.audit("integrations_lookup", role,
                   {"url": url, "providers": [r["provider"] for r in results]})
    return {"url": url, "results": results}


class FeedbackIn(BaseModel):
    label: str
    note: str = ""


@app.post("/v1/cases/{case_id}/feedback")
def case_feedback(case_id: int, payload: FeedbackIn,
                  role: str = analyst) -> dict:
    _get_case_or_404(case_id)
    try:
        record = get_feedback_store().add(case_id, payload.label, payload.note)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    security.audit("case_feedback", role,
                   {"case_id": case_id, "label": payload.label})
    return record


@app.get("/v1/evaluation/feedback")
def feedback_evaluation(_role: str = viewer) -> dict:
    return get_feedback_store().summary()
