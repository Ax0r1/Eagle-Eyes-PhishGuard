"""v5 Part 1: TI layer, STIX/TAXII, SIEM/SOAR, PostgreSQL adapter."""

from datetime import UTC, datetime, timedelta

from app.pg_store import PgStore
from app.siem_soar import (ElasticBulkAdapter, SoarWebhookAdapter,
                           SplunkHECAdapter, WebhookAdapter, cef_format,
                           dispatch, event_from_report, sign_payload,
                           verify_signature)
from app.stix_taxii import TaxiiClient, build_bundle, import_bundle, validate_bundle
from app.threat_intel_layer import (ThreatIntelService, normalise_indicator,
                                    parse_feed)

REPORT = {
    "verdict": "phishing", "score": 100, "severity": "CRITICAL",
    "confidence": 0.95, "recommended_action": "quarantine",
    "channel": "sms", "summary": "Fake bank lure",
    "indicators": {"urls": ["https://emiratesnbd-secure.example.top/verify"],
                   "domains": ["emiratesnbd-secure.example.top"],
                   "ips": ["203.0.113.9"], "emails": ["x@evil.example"]},
    "evidence": [{"code": "brand_in_domain", "agent": "url_domain",
                  "points": 50, "title": "Brand on unrelated domain"}],
}


# ---------------------------------------------------------- normalisation
def test_normalise_types():
    assert normalise_indicator("HTTPS://Evil.Top/Login/").value == \
        "https://evil.top/Login"
    assert normalise_indicator("Evil.TOP.").type == "domain"
    assert normalise_indicator("203.0.113.9").type == "ip"
    assert normalise_indicator("::1").value == "::1"
    assert normalise_indicator("A" * 64).type == "hash"
    assert normalise_indicator("User@Evil.Example").value == "user@evil.example"
    assert normalise_indicator("+971 50 123 4567").value == "+971501234567"
    assert normalise_indicator("not an indicator!!") is None
    assert normalise_indicator("") is None


# -------------------------------------------------------------- ingestion
def test_ingest_dedupe_expiry_lookup():
    svc = ThreatIntelService(ttl_days=30)
    r1 = svc.ingest_text("evil.top\nhttps://bad.example/login\n# comment\n",
                         "feed-a")
    assert r1["accepted"] == 2 and r1["rejected"] == 0
    r2 = svc.ingest_text("evil.top\n", "feed-b")
    assert r2["accepted"] == 0 and r2["duplicates"] == 1
    hit = svc.lookup("https://evil.top/anything")
    assert hit["malicious"] is True
    assert hit["evidence"][0]["source"] == "feed-b"  # provenance updated
    assert svc.lookup("https://good.example/")["malicious"] is False
    # Expire everything, then lookup must not call it malicious.
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    svc._conn.execute("UPDATE ti_indicators SET expires_at=?", (past,))
    svc._conn.commit()
    expired = svc.lookup("evil.top")
    assert expired["malicious"] is False
    assert expired["evidence"][0]["expired"] is True
    assert svc.purge_expired() == 2
    assert svc.history("evil.top")  # reputation history retained


def test_parse_csv_json_stix_feeds():
    csv_inds, rej = parse_feed("url,threat\nhttps://a.example/x,phish\n", "csv")
    assert [i.type for i in csv_inds] == ["url"] and rej == 0
    json_inds, _ = parse_feed(
        '[{"value":"b.example","type":"domain","confidence":0.9},"c.example"]',
        "json")
    assert {i.value for i in json_inds} == {"b.example", "c.example"}
    bundle = build_bundle(REPORT, {"id": 7})
    stix_inds, _ = parse_feed(__import__("json").dumps(bundle), "json")
    values = {i.value for i in stix_inds}
    assert "emiratesnbd-secure.example.top" in values
    assert "203.0.113.9" in values


def test_lookup_all_honest_unconfigured(monkeypatch):
    for var in ("URLHAUS_AUTH_KEY", "PHISHTANK_API_KEY",
                "GOOGLE_SAFE_BROWSING_API_KEY", "GSB_API_KEY",
                "VIRUSTOTAL_API_KEY", "VT_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    svc = ThreatIntelService()
    result = svc.lookup_all("https://unknown.example/")
    assert result["malicious"] is False
    assert result["providers_configured"] == 0
    assert all(p["status"] == "unconfigured" and p["malicious"] is None
               for p in result["providers"])
    health = svc.feed_health()
    assert health["indicators"] == 0 and len(health["providers"]) == 4


# ------------------------------------------------------------------- STIX
def test_stix_bundle_structure_and_import():
    bundle = build_bundle(REPORT, {"id": 7})
    assert validate_bundle(bundle) == []
    types = {o["type"] for o in bundle["objects"]}
    assert {"identity", "indicator", "url", "observed-data",
            "relationship", "report"} <= types
    svc = ThreatIntelService()
    result = import_bundle(bundle, svc)
    assert result["accepted"] >= 3
    assert svc.lookup("emiratesnbd-secure.example.top")["malicious"] is True


def test_taxii_unconfigured(monkeypatch):
    monkeypatch.delenv("TAXII_BASE_URL", raising=False)
    client = TaxiiClient()
    assert client.status()["configured"] is False
    assert client.discovery()["status"] == "unconfigured"
    assert client.get_objects("abc")["status"] == "unconfigured"
    assert client.publish_bundle(build_bundle(REPORT))["status"] == "unconfigured"
    svc = ThreatIntelService()
    assert client.pull_into(svc)["status"] == "unconfigured"


# -------------------------------------------------------------- SIEM/SOAR
def test_webhook_hmac_sign_verify():
    body = b'{"verdict":"phishing"}'
    headers = sign_payload(body, "s3cret")
    assert verify_signature(body, "s3cret",
                            headers["X-PhishGuard-Timestamp"],
                            headers["X-PhishGuard-Signature"])
    assert not verify_signature(body + b"x", "s3cret",
                                headers["X-PhishGuard-Timestamp"],
                                headers["X-PhishGuard-Signature"])
    assert not verify_signature(body, "wrong",
                                headers["X-PhishGuard-Timestamp"],
                                headers["X-PhishGuard-Signature"])


def test_adapters_dry_run_and_unconfigured(monkeypatch):
    for var in ("SIEM_WEBHOOK_URL", "SOAR_WEBHOOK_URL", "SPLUNK_HEC_URL",
                "SPLUNK_HEC_TOKEN", "ELASTIC_URL"):
        monkeypatch.delenv(var, raising=False)
    event = event_from_report(REPORT, {"id": 7})
    assert WebhookAdapter().send(event)["status"] == "unconfigured"
    dry = WebhookAdapter(url="https://siem.example/hook",
                         secret="k").send(event, dry_run=True)
    assert dry["status"] == "dry_run"
    assert "X-PhishGuard-Signature" in dry["headers"]
    assert SplunkHECAdapter().send(event)["status"] == "unconfigured"
    splunk_dry = SplunkHECAdapter(url="https://splunk:8088", token="t").send(
        event, dry_run=True)
    assert "phishguard:analysis" in splunk_dry["body"]
    elastic = ElasticBulkAdapter()
    ndjson = elastic.build_ndjson([event])
    assert ndjson.count("\n") == 2 and '"_index"' in ndjson
    assert elastic.send([event])["status"] == "unconfigured"
    action = SoarWebhookAdapter().build_action(REPORT, {"id": 7})
    assert action["action"] == "quarantine"
    assert action["requires_human_approval"] is True
    results = dispatch(REPORT, {"id": 7}, dry_run=True)
    assert len(results) == 5


def test_cef_format():
    line = cef_format(event_from_report(REPORT, {"id": 7}))
    assert line.startswith("CEF:0|EagleEyes|PhishGuard|5.0|")
    assert "|9|" in line  # phishing severity
    assert "cs1=phishing" in line and "cn1=100" in line
    assert "request=https://emiratesnbd-secure.example.top/verify" in line


# ------------------------------------------------------------- PostgreSQL
def test_pg_status_honest(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_DATABASE_URL", raising=False)
    store = PgStore()
    status = store.status()
    assert status["configured"] is False
    assert status["dsn_configured"] is False
    assert "SQLite" in status["detail"]
    assert store.apply_migration()["status"] == "unconfigured"
    # Migration file carries the required schema pieces.
    from app.pg_store import MIGRATION
    sql = MIGRATION.read_text()
    for needle in ("CREATE EXTENSION IF NOT EXISTS vector", "vector(384)",
                   "ivfflat", "tenants", "graph_nodes", "graph_edges",
                   "ti_indicators", "campaign_case_pairs"):
        assert needle in sql
    try:
        PgStore._vector_literal([0.1, 0.2])
        raise AssertionError("wrong-dim embedding accepted")
    except ValueError:
        pass
