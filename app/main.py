"""FastAPI entry point. The core also works without FastAPI via the CLI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import enterprise_auth
from . import integrations as integrations_mod
from . import observability, security
from .visual_compare import VisualRegistry
from .cases import CaseStore
from .incidents import IncidentStore
from .feedback import FeedbackStore
from .config import Settings
from .eml_parser import parse_eml
from .orchestrator import Orchestrator
from .report_export import evidence_csv, render_html_report, stix_bundle
from .schemas import AnalysisRequest

STATIC_DIR = Path(__file__).parent / "static"


# -- security: auth roles, rate limiting, headers, audit ----------------- #
def require_role(minimum: str):
    """Dependency factory. Open when no API keys and no OIDC are set.

    A presented Bearer JWT (enterprise OIDC) takes precedence and is
    fully validated; an invalid token is rejected, never downgraded
    to the API-key path. Auth outcomes are audited (no token material).
    """
    def _check(x_api_key: str | None = Header(default=None),
               authorization: str | None = Header(default=None)) -> str:
        try:
            identity = enterprise_auth.authenticate_bearer(authorization)
        except enterprise_auth.AuthError as exc:
            security.audit("auth_failure", None,
                           {"method": "oidc", "reason": str(exc)})
            raise HTTPException(status_code=401,
                                detail=f"invalid bearer token: {exc}") from exc
        if identity is not None:
            role = identity["role"]
            security.audit("auth_success", role,
                           {"method": "oidc",
                            "subject": identity["subject"],
                            "org": identity["org"]})
        else:
            role = security.authenticate(x_api_key)
            if role is None:
                security.audit("auth_failure", None, {"method": "api_key"})
                raise HTTPException(
                    status_code=401, detail="invalid or missing API key")
        if not security.role_allows(role, minimum):
            raise HTTPException(status_code=403,
                                detail=f"requires {minimum} role")
        return role
    return _check


viewer = Depends(require_role("viewer"))
analyst = Depends(require_role("analyst"))
admin = Depends(require_role("admin"))


def resolve_org(x_api_key: str | None = Header(default=None),
                x_org_id: str | None = Header(default=None),
                authorization: str | None = Header(default=None)) -> str:
    """Tenant for this request.

    A key bound to an org (``key:role:org``) pins the tenant; a
    conflicting X-Org-Id header is rejected. Unbound keys / open local
    mode take the header, defaulting to ``default``.
    """
    try:
        bearer = enterprise_auth.authenticate_bearer(authorization)
    except enterprise_auth.AuthError:
        bearer = None  # require_role rejects the request with 401
    if bearer is not None and bearer.get("org"):
        if x_org_id and x_org_id != bearer["org"]:
            raise HTTPException(status_code=403,
                                detail="token is bound to another org")
        return str(bearer["org"])
    identity = security.authenticate_identity(x_api_key)
    bound = identity[1] if identity else None
    if bound:
        if x_org_id and x_org_id != bound:
            raise HTTPException(status_code=403,
                                detail="API key is bound to another org")
        return bound
    return (x_org_id or "default").strip() or "default"


org_dep = Depends(resolve_org)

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


def _save_case(report: dict, request: AnalysisRequest, kind: str,
               org_id: str = "default") -> dict:
    try:
        report["case_id"] = get_store().save_case(
            report, _request_summary(request, kind), org_id=org_id)
    except Exception:  # noqa: BLE001 - history must never break analysis
        report["case_id"] = None
    return report


def _get_case_or_404(case_id: int, org_id: str = "default") -> dict:
    case = get_store().get_case(case_id, org_id=org_id)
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
    import time as _time

    _started = _time.perf_counter()
    if request.url.path != "/health":
        identity = request.headers.get("x-api-key") or (
            request.client.host if request.client else "unknown")
        if not security.get_limiter().allow(identity):
            return JSONResponse({"detail": "rate limit exceeded"},
                                status_code=429,
                                headers=security.SECURITY_HEADERS)
    response = await call_next(request)
    observability.METRICS.record_request(
        request.method, response.status_code,
        _time.perf_counter() - _started)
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
def analyse(payload: AnalyseIn, role: str = analyst,
            org_id: str = org_dep) -> dict:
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
    result = _save_case(report.to_dict(), request, kind, org_id)
    observability.METRICS.record_analysis(
        str(result.get("verdict")), result.get("engine_status"))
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
                      role: str = analyst,
                      org_id: str = org_dep) -> dict:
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
    result = _save_case(report.to_dict(), request, "eml", org_id)
    observability.METRICS.record_analysis(
        str(result.get("verdict")), result.get("engine_status"))
    security.audit("analyse_eml", role, {
        "case_id": result.get("case_id"), "verdict": result.get("verdict"),
        "score": result.get("score"), "sender": request.sender})
    return result


@app.get("/v1/cases")
def list_cases(limit: int = Query(50, ge=1, le=500),
               verdict: str | None = None, _role: str = viewer,
               org_id: str = org_dep) -> dict:
    return {"cases": get_store().list_cases(
        limit=limit, verdict=verdict, org_id=org_id)}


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
def case_stats(_role: str = viewer, org_id: str = org_dep) -> dict:
    return get_store().stats(org_id=org_id)


@app.get("/v1/cases/{case_id}")
def get_case(case_id: int, _role: str = viewer,
             org_id: str = org_dep) -> dict:
    return _get_case_or_404(case_id, org_id)


@app.delete("/v1/cases/{case_id}")
def delete_case(case_id: int, role: str = admin,
                org_id: str = org_dep) -> dict:
    if not get_store().delete_case(case_id, org_id=org_id):
        raise HTTPException(status_code=404, detail="case not found")
    security.audit("case_delete", role, {"case_id": case_id})
    return {"deleted": case_id}


@app.get("/v1/cases/{case_id}/report.html")
def case_report_html(case_id: int, lang: str = "en", _role: str = viewer,
                   org_id: str = org_dep) -> HTMLResponse:
    case = _get_case_or_404(case_id, org_id)
    return HTMLResponse(
        render_html_report(case["report"], case=case,
                           lang="ar" if lang == "ar" else "en"),
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}.html"'},
    )


@app.get("/v1/cases/{case_id}/stix.json")
def case_stix(case_id: int, _role: str = viewer,
             org_id: str = org_dep) -> JSONResponse:
    case = _get_case_or_404(case_id, org_id)
    return JSONResponse(
        stix_bundle(case["report"], case=case),
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}-stix.json"'},
    )


@app.get("/v1/cases/{case_id}/evidence.csv")
def case_evidence_csv(case_id: int, _role: str = viewer,
             org_id: str = org_dep) -> Response:
    case = _get_case_or_404(case_id, org_id)
    return Response(
        evidence_csv(case["report"]),
        media_type="text/csv",
        headers={"Content-Disposition":
                 f'attachment; filename="phishguard-case-{case_id}-evidence.csv"'},
    )


# -- v4: integrations + analyst feedback --------------------------------- #
_feedback_stores: dict[str, FeedbackStore] = {}


def get_feedback_store() -> FeedbackStore:
    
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
                  role: str = analyst, org_id: str = org_dep) -> dict:
    _get_case_or_404(case_id, org_id)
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


# -- v5: SOC incidents, observability, backup --------------------------- #
_incident_stores: dict[str, IncidentStore] = {}


def get_incident_store() -> IncidentStore:
    import os

    path = os.environ.get("PHISHGUARD_CASE_DB", "./phishguard_cases.db")
    if path not in _incident_stores:
        _incident_stores[path] = IncidentStore(path)
    return _incident_stores[path]


class IncidentIn(BaseModel):
    title: str
    description: str = ""
    severity: str = "medium"
    assignee: str | None = None
    case_ids: list[int] = Field(default_factory=list)


class IncidentUpdateIn(BaseModel):
    title: str | None = None
    description: str | None = None
    severity: str | None = None
    assignee: str | None = None
    case_ids: list[int] | None = None


class TransitionIn(BaseModel):
    status: str
    note: str = ""


class TimelineIn(BaseModel):
    event_type: str = "note"
    detail: str


def _incident_or_404(incident_id: int, org_id: str) -> dict:
    incident = get_incident_store().get(incident_id, org_id=org_id)
    if incident is None:  # cross-tenant reads look like absence
        raise HTTPException(status_code=404, detail="incident not found")
    return incident


@app.post("/v1/incidents", status_code=201)
def create_incident(payload: IncidentIn, role: str = analyst,
                    org_id: str = org_dep) -> dict:
    try:
        incident = get_incident_store().create(
            payload.title, payload.description, payload.severity,
            payload.assignee, payload.case_ids, org_id=org_id, actor=role)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    security.audit("incident_create", role,
                   {"incident_id": incident["id"], "org_id": org_id})
    return incident


@app.get("/v1/incidents")
def list_incidents(status: str | None = None, severity: str | None = None,
                   assignee: str | None = None, q: str | None = None,
                   limit: int = Query(100, ge=1, le=500),
                   _role: str = viewer, org_id: str = org_dep) -> dict:
    return {"incidents": get_incident_store().list(
        org_id=org_id, status=status, severity=severity,
        assignee=assignee, query=q, limit=limit)}


@app.get("/v1/incidents/stats")
def incident_stats(_role: str = viewer, org_id: str = org_dep) -> dict:
    return get_incident_store().stats(org_id=org_id)


@app.get("/v1/incidents/{incident_id}")
def get_incident(incident_id: int, _role: str = viewer,
                 org_id: str = org_dep) -> dict:
    return _incident_or_404(incident_id, org_id)


@app.patch("/v1/incidents/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdateIn,
                    role: str = analyst, org_id: str = org_dep) -> dict:
    fields = {k: v for k, v in payload.model_dump().items() if v is not None}
    try:
        incident = get_incident_store().update(
            incident_id, org_id=org_id, actor=role, **fields)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    security.audit("incident_update", role,
                   {"incident_id": incident_id, "org_id": org_id})
    return incident


@app.post("/v1/incidents/{incident_id}/transition")
def transition_incident(incident_id: int, payload: TransitionIn,
                        role: str = analyst,
                        org_id: str = org_dep) -> dict:
    try:
        incident = get_incident_store().transition(
            incident_id, payload.status, org_id=org_id, actor=role,
            note=payload.note)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    security.audit("incident_transition", role,
                   {"incident_id": incident_id, "status": payload.status,
                    "org_id": org_id})
    return incident


@app.post("/v1/incidents/{incident_id}/escalate")
def escalate_incident(incident_id: int, payload: TransitionIn | None = None,
                      role: str = analyst, org_id: str = org_dep) -> dict:
    incident = get_incident_store().escalate(
        incident_id, org_id=org_id, actor=role,
        note=payload.note if payload else "")
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    security.audit("incident_escalate", role,
                   {"incident_id": incident_id, "org_id": org_id})
    return incident


@app.get("/v1/incidents/{incident_id}/timeline")
def incident_timeline(incident_id: int, _role: str = viewer,
                      org_id: str = org_dep) -> dict:
    timeline = get_incident_store().timeline(incident_id, org_id=org_id)
    if timeline is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return {"incident_id": incident_id, "timeline": timeline}


@app.post("/v1/incidents/{incident_id}/timeline", status_code=201)
def add_incident_timeline(incident_id: int, payload: TimelineIn,
                          role: str = analyst,
                          org_id: str = org_dep) -> dict:
    incident = get_incident_store().add_timeline(
        incident_id, payload.event_type, payload.detail,
        org_id=org_id, actor=role)
    if incident is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return incident


@app.delete("/v1/incidents/{incident_id}")
def delete_incident(incident_id: int, role: str = admin,
                    org_id: str = org_dep) -> dict:
    if not get_incident_store().delete(incident_id, org_id=org_id):
        raise HTTPException(status_code=404, detail="incident not found")
    security.audit("incident_delete", role,
                   {"incident_id": incident_id, "org_id": org_id})
    return {"deleted": incident_id}


@app.get("/metrics", include_in_schema=False)
def metrics(_role: str = viewer) -> Response:
    return Response(observability.METRICS.render_prometheus(),
                    media_type="text/plain; version=0.0.4")


@app.get("/health/deep")
def health_deep(_role: str = viewer) -> dict:
    return observability.deep_health()


@app.post("/v1/backup", status_code=201)
def create_backup(role: str = admin) -> dict:
    try:
        manifest = observability.create_backup()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    security.audit("backup_create", role, {"file": manifest["file"]})
    return manifest


@app.get("/v1/backup")
def list_backups(_role: str = admin) -> dict:
    return {"backups": observability.list_backups()}


# -- v6: enterprise auth status + visual brand registry ------------------ #
@app.get("/v1/auth/status")
def auth_status(_role: str = viewer) -> dict:
    """OIDC/JWT configuration status. Never returns secret material."""
    return enterprise_auth.auth_status()


_visual_registries: dict[str, VisualRegistry] = {}


def get_visual_registry() -> VisualRegistry:
    path = os.environ.get("PHISHGUARD_VISUAL_DB",
                          os.environ.get("PHISHGUARD_CASE_DB",
                                         "./phishguard_cases.db"))
    if path not in _visual_registries:
        _visual_registries[path] = VisualRegistry(path)
    return _visual_registries[path]


class VisualReferenceIn(BaseModel):
    brand: str
    image_base64: str
    label: str = ""
    official_domains: list[str] | None = None


class VisualCompareIn(BaseModel):
    image_base64: str
    ocr_text: str = ""
    url: str = ""


def _decode_image(raw: str) -> bytes:
    import base64
    import binascii

    try:
        return base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422,
                            detail="image_base64 is not valid base64") from exc


@app.get("/v1/visual/references")
def list_visual_references(_role: str = viewer) -> dict:
    return {"references": get_visual_registry().list()}


@app.post("/v1/visual/references", status_code=201)
def register_visual_reference(payload: VisualReferenceIn,
                              role: str = analyst) -> dict:
    try:
        reference = get_visual_registry().register(
            payload.brand, _decode_image(payload.image_base64),
            payload.label, payload.official_domains)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    security.audit("visual_reference_register", role,
                   {"brand": payload.brand, "reference_id": reference["id"]})
    return reference


@app.post("/v1/visual/compare")
def compare_visual(payload: VisualCompareIn, role: str = analyst) -> dict:
    result = get_visual_registry().compare(
        _decode_image(payload.image_base64), payload.ocr_text, payload.url)
    security.audit("visual_compare", role,
                   {"score": result.get("score"),
                    "matches": len(result.get("matches", []))})
    return result
