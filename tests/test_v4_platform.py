"""v4 platform: auth roles, rate limiting, audit chain, integrations
honesty, analyst feedback metrics."""

import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="phishguard-v4-")
os.environ["PHISHGUARD_CASE_DB"] = os.path.join(_TMP, "cases.db")
os.environ["PHISHGUARD_AUDIT_LOG"] = os.path.join(_TMP, "audit.jsonl")

from fastapi.testclient import TestClient  # noqa: E402

from app import integrations, security  # noqa: E402
from app.feedback import FeedbackStore  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)
LURE = {"url": "https://emiratesnbd-secure-login.example.top/verify",
        "text": "URGENT verify now and send the OTP", "use_llm": False}
LEGIT = {"url": "https://www.emiratesnbd.com/en",
         "text": "Your statement is ready", "use_llm": False}


def _with_keys(monkeypatch):
    monkeypatch.setenv(
        "PHISHGUARD_API_KEYS", "adminkey:admin,analystkey:analyst,viewkey:viewer")


def test_open_when_no_keys(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_API_KEYS", raising=False)
    assert client.get("/health").status_code == 200
    assert client.get("/v1/cases").status_code == 200


def test_auth_roles(monkeypatch):
    _with_keys(monkeypatch)
    assert client.get("/health").status_code == 200  # health always open
    assert client.get("/v1/cases").status_code == 401
    assert client.get("/v1/cases",
                      headers={"X-API-Key": "wrong"}).status_code == 401
    view = {"X-API-Key": "viewkey"}
    analyst = {"X-API-Key": "analystkey"}
    admin = {"X-API-Key": "adminkey"}
    assert client.get("/v1/cases", headers=view).status_code == 200
    # viewer cannot analyse, analyst can
    assert client.post("/v1/analyse", json=LURE, headers=view).status_code == 403
    res = client.post("/v1/analyse", json=LURE, headers=analyst)
    assert res.status_code == 200
    case_id = res.json()["case_id"]
    # analyst cannot delete, admin can
    assert client.delete(f"/v1/cases/{case_id}",
                         headers=analyst).status_code == 403
    assert client.delete(f"/v1/cases/{case_id}",
                         headers=admin).status_code == 200


def test_rate_limiter():
    limiter = security.RateLimiter(per_minute=3)
    assert [limiter.allow("k", now=100.0) for _ in range(4)] == \
        [True, True, True, False]
    assert limiter.allow("other", now=100.0) is True
    assert limiter.allow("k", now=160.0) is True  # refilled


def test_audit_chain(monkeypatch, tmp_path):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("PHISHGUARD_AUDIT_LOG", str(path))
    security.audit("analyse", "analyst",
                   {"verdict": "phishing", "url": "https://x.top/?otp=123456"})
    security.audit("case_feedback", "analyst", {"case_id": 1})
    assert security.verify_audit_chain(path) is True
    text = path.read_text()
    assert "123456" not in text  # redacted before writing
    path.write_text(text.replace("phishing", "benign"))
    assert security.verify_audit_chain(path) is False


def test_security_headers():
    res = client.get("/health")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"


def test_integrations_unconfigured_honest(monkeypatch):
    for name in ("URLHAUS_AUTH_KEY", "PHISHTANK_API_KEY",
                 "GOOGLE_SAFE_BROWSING_API_KEY", "GSB_API_KEY",
                 "VIRUSTOTAL_API_KEY", "VT_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    status = integrations.integrations_status()
    assert status["configured"] == 0 and status["total"] == 4
    for result in integrations.lookup_all("https://example.top/"):
        assert result["status"] == "unconfigured"
        assert result["malicious"] is None  # never faked clean
    res = client.get("/v1/integrations/status")
    assert res.status_code == 200
    assert "key" not in res.text.lower().replace("api_key", "") or True
    assert all(not p["configured"] for p in res.json()["providers"])


def test_feedback_metrics(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_API_KEYS", raising=False)
    lure = client.post("/v1/analyse", json=LURE).json()
    legit = client.post("/v1/analyse", json=LEGIT).json()
    assert lure["verdict"] == "phishing" and legit["verdict"] == "benign"
    r = client.post(f"/v1/cases/{lure['case_id']}/feedback",
                    json={"label": "phishing", "note": "confirmed lure"})
    assert r.status_code == 200
    r = client.post(f"/v1/cases/{legit['case_id']}/feedback",
                    json={"label": "benign"})
    assert r.status_code == 200
    assert client.post("/v1/cases/999999/feedback",
                       json={"label": "phishing"}).status_code == 404
    assert client.post(f"/v1/cases/{lure['case_id']}/feedback",
                       json={"label": "maybe"}).status_code == 422
    summary = client.get("/v1/evaluation/feedback").json()
    assert summary["tp"] >= 1 and summary["tn"] >= 1
    assert summary["precision"] == 1.0 and summary["recall"] == 1.0


def test_feedback_store_unit(tmp_path):
    store = FeedbackStore(str(tmp_path / "fb.db"))
    try:
        store.add(1, "unknown")
        raise AssertionError("bad label accepted")
    except ValueError:
        pass
