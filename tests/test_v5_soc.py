"""v5 SOC: incidents, multi-tenancy, observability, backup."""

import pytest
from fastapi.testclient import TestClient

from app import observability, security
from app.cases import CaseStore
from app.incidents import IncidentStore
from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db = tmp_path / "cases.db"
    monkeypatch.setenv("PHISHGUARD_CASE_DB", str(db))
    monkeypatch.setenv("PHISHGUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("PHISHGUARD_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.delenv("PHISHGUARD_API_KEYS", raising=False)
    with TestClient(app) as test_client:
        yield test_client


# -- incident workflow --------------------------------------------------- #
def test_incident_workflow_and_invalid_transition():
    store = IncidentStore(":memory:")
    incident = store.create("Fake bank campaign", severity="high",
                            case_ids=[1, 2], actor="analyst")
    assert incident["status"] == "new"
    assert incident["sla_due_at"] > incident["created_at"]
    with pytest.raises(ValueError):
        store.transition(incident["id"], "resolved")  # new -> resolved
    for status in ("triaged", "investigating", "contained",
                   "resolved", "closed"):
        incident = store.transition(incident["id"], status, actor="analyst")
        assert incident["status"] == status
    assert incident["resolved_at"]
    reopened = store.transition(incident["id"], "investigating")
    assert reopened["status"] == "investigating"


def test_timeline_append_only_and_escalation():
    store = IncidentStore(":memory:")
    incident = store.create("Lure", severity="medium")
    store.add_timeline(incident["id"], "evidence",
                       "domain example.top seen", actor="analyst")
    escalated = store.escalate(incident["id"], actor="lead", note="spreading")
    assert escalated["escalated"] and escalated["severity"] == "high"
    timeline = store.timeline(incident["id"])
    assert [e["event_type"] for e in timeline] == [
        "created", "evidence", "escalated"]
    assert "example.top" in timeline[1]["detail"]


def test_incident_search_filter():
    store = IncidentStore(":memory:")
    store.create("Salik fine lure", severity="high", assignee="sara")
    store.create("Job scam", severity="low", assignee="omar")
    assert len(store.list(query="Salik")) == 1
    assert len(store.list(severity="low")) == 1
    assert len(store.list(assignee="sara")) == 1
    assert store.stats()["open"] == 2


# -- multi-tenancy ------------------------------------------------------- #
def test_store_tenant_isolation():
    incidents = IncidentStore(":memory:")
    mine = incidents.create("Acme incident", org_id="acme")
    assert incidents.get(mine["id"], org_id="other") is None
    assert incidents.list(org_id="other") == []
    assert incidents.transition(mine["id"], "triaged",
                                org_id="other") is None
    cases = CaseStore(":memory:")
    case_id = cases.save_case(
        {"verdict": "phishing", "score": 90,
         "recommended_action": "quarantine", "summary": "x"},
        {"url": "https://example.top"}, org_id="acme")
    assert cases.get_case(case_id, org_id="other") is None
    assert cases.list_cases(org_id="other") == []
    assert cases.stats(org_id="other")["total"] == 0
    assert cases.stats(org_id="acme")["total"] == 1


def test_api_key_org_binding_parse():
    identities = security.parse_api_identities(
        "k1:admin:acme,k2:analyst,k3:viewer:beta,bad:superuser:acme")
    assert identities["k1"] == ("admin", "acme")
    assert identities["k2"] == ("analyst", None)
    assert identities["bad"] == ("analyst", "acme")
    assert security.parse_api_keys("k1:admin:acme") == {"k1": "admin"}


def test_api_tenant_isolation_and_rbac(client, monkeypatch):
    monkeypatch.setenv(
        "PHISHGUARD_API_KEYS",
        "adminkey:admin,acmekey:analyst:acme,viewkey:viewer:acme,"
        "betakey:analyst:beta")
    acme = {"X-Api-Key": "acmekey"}
    beta = {"X-Api-Key": "betakey"}
    created = client.post("/v1/incidents", headers=acme,
                          json={"title": "Acme lure", "severity": "high"})
    assert created.status_code == 201
    iid = created.json()["id"]
    assert created.json()["org_id"] == "acme"
    # Cross-tenant access is indistinguishable from absence.
    assert client.get(f"/v1/incidents/{iid}", headers=beta).status_code == 404
    assert client.get("/v1/incidents", headers=beta).json()["incidents"] == []
    # Bound key cannot spoof another org via header.
    spoof = client.get("/v1/incidents",
                       headers={**acme, "X-Org-Id": "beta"})
    assert spoof.status_code == 403
    # Viewer cannot create; analyst cannot delete; admin can.
    assert client.post("/v1/incidents", headers={"X-Api-Key": "viewkey"},
                       json={"title": "x"}).status_code == 403
    assert client.delete(f"/v1/incidents/{iid}",
                         headers=acme).status_code == 403
    assert client.delete(f"/v1/incidents/{iid}",
                         headers={"X-Api-Key": "adminkey",
                                  "X-Org-Id": "acme"}).status_code == 200


def test_api_incident_lifecycle(client):
    created = client.post("/v1/incidents",
                          json={"title": "Campaign", "severity": "critical",
                                "case_ids": [7]})
    assert created.status_code == 201
    iid = created.json()["id"]
    bad = client.post(f"/v1/incidents/{iid}/transition",
                      json={"status": "resolved"})
    assert bad.status_code == 422
    ok = client.post(f"/v1/incidents/{iid}/transition",
                     json={"status": "triaged", "note": "confirmed"})
    assert ok.status_code == 200 and ok.json()["status"] == "triaged"
    note = client.post(f"/v1/incidents/{iid}/timeline",
                       json={"event_type": "evidence",
                             "detail": "shared domain example.top"})
    assert note.status_code == 201
    timeline = client.get(f"/v1/incidents/{iid}/timeline").json()["timeline"]
    assert [e["event_type"] for e in timeline] == [
        "created", "status", "evidence"]
    assert client.get("/v1/incidents/stats").json()["open"] == 1


def test_api_cases_org_scoped(client):
    headers = {"X-Org-Id": "acme"}
    analysed = client.post(
        "/v1/analyze", headers=headers,
        json={"url": "https://emiratesnbd-secure.example.top/verify",
              "text": "URGENT verify now", "use_llm": False})
    assert analysed.status_code == 200
    case_id = analysed.json()["case_id"]
    assert client.get(f"/v1/cases/{case_id}",
                      headers={"X-Org-Id": "beta"}).status_code == 404
    assert client.get("/v1/cases",
                      headers={"X-Org-Id": "beta"}).json()["cases"] == []
    assert len(client.get("/v1/cases",
                          headers=headers).json()["cases"]) == 1


# -- observability ------------------------------------------------------- #
def test_metrics_and_deep_health(client):
    client.post("/v1/analyze",
                json={"url": "https://example.top/login",
                      "text": "verify now", "use_llm": False})
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    body = metrics.text
    assert "phishguard_http_requests_total" in body
    assert "phishguard_analyses_total" in body
    assert 'phishguard_http_request_duration_seconds_bucket{le="+Inf"}' in body
    assert "phishguard_engine_failures_total" in body
    deep = client.get("/health/deep").json()
    assert deep["database"]["ok"] is True
    assert deep["version"]
    assert deep["integrations"]["total"] >= 4


def test_backup_restore_roundtrip(tmp_path):
    db = tmp_path / "cases.db"
    store = CaseStore(db)
    store.save_case({"verdict": "benign", "score": 0,
                     "recommended_action": "allow", "summary": "ok"},
                    {"url": "https://example.com"})
    manifest = observability.create_backup(db, tmp_path / "backups")
    assert manifest["sha256"]
    assert observability.list_backups(tmp_path / "backups")[0]["file"] \
        == manifest["file"]
    # Wipe and restore.
    db.unlink()
    result = observability.restore_backup(
        tmp_path / "backups" / manifest["file"], db)
    assert result["restored"] == manifest["file"]
    assert CaseStore(db).stats()["total"] == 1
    # Tampered snapshot is refused.
    snapshot = tmp_path / "backups" / manifest["file"]
    snapshot.write_bytes(snapshot.read_bytes() + b"tamper")
    with pytest.raises(ValueError):
        observability.restore_backup(snapshot, db)


def test_backup_api_admin_only(client, monkeypatch):
    client.post("/v1/analyze",
                json={"url": "https://example.com", "use_llm": False})
    created = client.post("/v1/backup")  # open local mode = admin
    assert created.status_code == 201
    assert created.json()["sha256"]
    assert len(client.get("/v1/backup").json()["backups"]) == 1
    monkeypatch.setenv("PHISHGUARD_API_KEYS", "viewkey:viewer")
    assert client.post("/v1/backup",
                       headers={"X-Api-Key": "viewkey"}).status_code == 403
