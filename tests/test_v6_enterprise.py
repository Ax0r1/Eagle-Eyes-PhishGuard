"""v6 Part 3: enterprise JWT auth, visual comparison, SOC UI smoke."""

import base64
import struct
import time
import zlib

import pytest

from app import enterprise_auth as ea
from app.visual_compare import VisualRegistry, histogram_overlap


def _png(w, h, pixel):
    raw = b"".join(b"\x00" + bytes(pixel) * w for _ in range(h))

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _gradient_png(w=64, h=64, invert=False):
    rows = []
    for y in range(h):
        row = b"".join(bytes((x * 255 // w, y * 255 // h, 128))
                       for x in (range(w - 1, -1, -1) if invert
                                 else range(w)))
        rows.append(b"\x00" + row)
    raw = b"".join(rows)

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


@pytest.fixture()
def oidc_env(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", "https://idp.example")
    monkeypatch.setenv("OIDC_AUDIENCE", "phishguard-api")
    monkeypatch.setenv("OIDC_HS256_SECRET", "test-secret")
    for name in ("OIDC_ROLE_CLAIM", "OIDC_ORG_CLAIM", "OIDC_ROLE_MAP"):
        monkeypatch.delenv(name, raising=False)


def _claims(**over):
    base = {"sub": "user-1", "iss": "https://idp.example",
            "aud": "phishguard-api", "exp": int(time.time()) + 600,
            "roles": ["soc-analyst"], "org_id": "acme"}
    base.update(over)
    return base


def test_hs256_valid_maps_role_and_org(oidc_env):
    token = ea.encode_hs256(_claims(), "test-secret")
    identity = ea.validate_token(token)
    assert identity["role"] == "analyst"
    assert identity["org"] == "acme"
    assert identity["subject"] == "user-1"


def test_hs256_expired_wrong_aud_wrong_iss_bad_sig(oidc_env):
    with pytest.raises(ea.AuthError, match="expired"):
        ea.validate_token(ea.encode_hs256(
            _claims(exp=int(time.time()) - 10), "test-secret"))
    with pytest.raises(ea.AuthError, match="audience"):
        ea.validate_token(ea.encode_hs256(
            _claims(aud="other-api"), "test-secret"))
    with pytest.raises(ea.AuthError, match="issuer"):
        ea.validate_token(ea.encode_hs256(
            _claims(iss="https://evil.example"), "test-secret"))
    with pytest.raises(ea.AuthError, match="signature"):
        ea.validate_token(ea.encode_hs256(_claims(), "wrong-secret"))


def test_alg_none_rejected(oidc_env):
    head = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(b'{"sub":"x"}').rstrip(b"=").decode()
    with pytest.raises(ea.AuthError, match="alg"):
        ea.validate_token(f"{head}.{body}.")


def test_role_mapping_precedence_and_map(monkeypatch):
    monkeypatch.delenv("OIDC_ROLE_CLAIM", raising=False)
    monkeypatch.delenv("OIDC_ROLE_MAP", raising=False)
    assert ea.map_role({"groups": ["viewers", "soc-admin"]}) == "admin"
    assert ea.map_role({"roles": ["unknown-group"]}) == "viewer"
    monkeypatch.setenv("OIDC_ROLE_MAP", "tier2=analyst,lead=admin")
    assert ea.map_role({"roles": ["tier2"]}) == "analyst"
    assert ea.map_role({"roles": ["lead"]}) == "admin"


def test_visual_compare_identical_vs_different(tmp_path):
    registry = VisualRegistry(tmp_path / "visual.db")
    assert registry.seed_brand_profiles() > 0
    genuine = _gradient_png()
    ref = registry.register("salik", genuine, "genuine page",
                            ["salik.rta.ae"])
    assert ref["has_reference_image"] and ref["color_histogram"]

    same = registry.compare(genuine, "Salik login",
                            "https://salik-fines.example.top/pay")
    top = same["matches"][0]
    assert top["similarity"] > 0.95
    assert top["ahash_distance"] == 0 and top["color_overlap"] == 1.0
    assert top["ocr_brand_claim"] is True
    assert top["on_official_domain"] is False
    assert any(e["code"] == "visual_impersonation"
               for e in same["evidence"])

    official = registry.compare(genuine, "Salik",
                                "https://salik.rta.ae/login")
    assert not any(e["code"] == "visual_impersonation"
                   for e in official["evidence"])

    different = registry.compare(_png(64, 64, (255, 255, 255)), "", "")
    assert different["matches"][0]["similarity"] < top["similarity"]
    assert histogram_overlap({"1,2,3": 1.0}, {"1,2,3": 1.0}) == 1.0


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_CASE_DB", str(tmp_path / "cases.db"))
    monkeypatch.setenv("PHISHGUARD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("PHISHGUARD_API_KEYS", raising=False)
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)


def test_soc_incident_endpoints_smoke(client):
    created = client.post("/v1/incidents", json={
        "title": "Salik lure wave", "severity": "high",
        "assignee": "analyst-1"})
    assert created.status_code == 201
    incident_id = created.json()["id"]
    assert client.get("/v1/incidents").json()["incidents"]
    moved = client.post(f"/v1/incidents/{incident_id}/transition",
                        json={"status": "triaged"})
    assert moved.json()["status"] == "triaged"
    note = client.post(f"/v1/incidents/{incident_id}/timeline",
                       json={"event_type": "evidence",
                             "detail": "fake Salik screenshot attached"})
    assert note.status_code == 201
    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline").json()["timeline"]
    assert any(e["event_type"] == "evidence" for e in timeline)
    dashboard = client.get("/")
    assert "incidents-list" in dashboard.text
    assert "incident-form" in dashboard.text


def test_bearer_auth_on_api(client, oidc_env, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_API_KEYS", "k-admin:admin")
    viewer = ea.encode_hs256(_claims(roles=["viewer"]), "test-secret")
    headers = {"Authorization": f"Bearer {viewer}"}
    assert client.get("/v1/incidents", headers=headers).status_code == 200
    # viewer cannot create incidents
    assert client.post("/v1/incidents", headers=headers,
                       json={"title": "x"}).status_code == 403
    # invalid token never downgrades to API key
    bad = ea.encode_hs256(_claims(), "wrong-secret")
    assert client.get("/v1/incidents", headers={
        "Authorization": f"Bearer {bad}",
        "X-Api-Key": "k-admin"}).status_code == 401
    status = client.get("/v1/auth/status", headers=headers).json()
    assert status["oidc_configured"] is True
    assert status["live_idp_tested"] is False


def test_visual_api_roundtrip(client):
    image = base64.b64encode(_gradient_png()).decode()
    created = client.post("/v1/visual/references", json={
        "brand": "salik", "image_base64": image,
        "official_domains": ["salik.rta.ae"]})
    assert created.status_code == 201
    compared = client.post("/v1/visual/compare", json={
        "image_base64": image, "ocr_text": "Salik",
        "url": "https://salik-pay.example.top/"})
    assert compared.status_code == 200
    assert compared.json()["matches"][0]["similarity"] > 0.95
