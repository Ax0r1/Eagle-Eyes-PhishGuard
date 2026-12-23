"""v4 core: event model, threat graph, risk-engine fields."""

from __future__ import annotations

from app.cases import CaseStore
from app.event_model import Channel, event_from_request, infer_channel
from app.orchestrator import Orchestrator
from app.schemas import AnalysisRequest, severity_for_score
from app.threat_graph import SHARED_INDICATOR_NOTE, ThreatGraph


def analyse(**kwargs):
    kwargs.setdefault("use_llm", False)
    return Orchestrator().analyse(AnalysisRequest(**kwargs))


# -- event model ----------------------------------------------------------- #
def test_event_builder_extracts_indicators():
    req = AnalysisRequest(
        url="https://emiratesnbd-secure.example.top/verify",
        text="URGENT verify now, call +971501234567 or mail a@evil.example",
        sender="Emirates NBD <alerts@evil.example>",
    )
    event = event_from_request(req)
    assert event.channel is Channel.EMAIL
    assert "example.top" in event.indicators.domains
    assert "evil.example" in event.indicators.domains
    assert event.indicators.urls
    assert "emiratesnbd" in event.indicators.brands
    assert event.id and event.timestamp
    assert 0.0 <= event.source_reliability <= 1.0
    # Summary is redacted: no raw phone / email local-part.
    assert "+971501234567" not in event.summary
    assert "alerts@" not in event.summary


def test_channel_inference():
    assert infer_channel(AnalysisRequest(qr_payload="https://x.example")) \
        is Channel.QR
    assert infer_channel(AnalysisRequest(phone_number="999")) is Channel.PHONE
    assert infer_channel(AnalysisRequest(image_text="salik fine")) \
        is Channel.IMAGE
    assert infer_channel(AnalysisRequest(
        attachments=[{"filename": "invoice.zip"}])) is Channel.ARCHIVE
    assert infer_channel(AnalysisRequest(
        attachments=[{"filename": "invoice.pdf"}])) is Channel.DOCUMENT
    assert infer_channel(AnalysisRequest(url="https://example.com")) \
        is Channel.URL
    assert infer_channel(AnalysisRequest(text="hello")) is Channel.SMS


def test_event_round_trip():
    event = event_from_request(AnalysisRequest(
        text="pay https://salik-pay.example.xyz now"))
    clone = type(event).from_dict(event.to_dict())
    assert clone.id == event.id
    assert clone.channel is event.channel
    assert clone.indicators.domains == event.indicators.domains


# -- severity / risk engine -------------------------------------------------- #
def test_severity_bands():
    assert severity_for_score(0).value == "LOW"
    assert severity_for_score(14).value == "LOW"
    assert severity_for_score(15).value == "GUARDED"
    assert severity_for_score(34).value == "GUARDED"
    assert severity_for_score(35).value == "MEDIUM"
    assert severity_for_score(64).value == "MEDIUM"
    assert severity_for_score(65).value == "HIGH"
    assert severity_for_score(84).value == "HIGH"
    assert severity_for_score(85).value == "CRITICAL"
    assert severity_for_score(100).value == "CRITICAL"


def test_report_risk_fields():
    report = analyse(
        url="https://emiratesnbd-secure-login.example.top/verify",
        text="URGENT verify now and send the OTP code")
    data = report.to_dict()
    assert data["verdict"] == "phishing"
    assert data["severity"] in ("HIGH", "CRITICAL")
    assert data["confidence_score"] == data["confidence"]
    assert data["analysis_timestamp"]
    assert data["event_id"] and data["channel"] == "sms"
    assert isinstance(data["source_reliability"], float)
    # Missing info is explicit, never silently "safe".
    assert any("Network checks off" in m for m in data["missing_information"])
    assert any("Deep scan off" in m for m in data["missing_information"])
    statuses = {e["name"]: e["status"] for e in data["engine_status"]}
    assert statuses["url_domain"] == "ok"
    assert statuses["domain_intel"] == "skipped"
    assert statuses["deep_scan"] == "skipped"
    assert statuses["llm"] == "skipped"
    assert all(e["status"] in ("ok", "skipped", "failed")
               for e in data["engine_status"])


def test_benign_report_still_reports_missing_info():
    data = analyse(url="https://www.emiratesnbd.com/en").to_dict()
    assert data["verdict"] == "benign"
    assert data["severity"] == "LOW"
    assert data["missing_information"]  # unknown != proven safe


# -- threat graph ------------------------------------------------------------ #
def _ingest(graph, case_id, url, text="URGENT verify now send OTP"):
    req = AnalysisRequest(url=url, text=text, use_llm=False)
    report = Orchestrator().analyse(req)
    event = event_from_request(req)
    return graph.ingest(event, report.to_dict(), case_id=case_id)


def test_graph_ingest_and_export():
    graph = ThreatGraph(":memory:")
    result = _ingest(graph, 1, "https://emiratesnbd-secure.example.top/verify")
    assert result["anchor"] == "case:1"
    exported = graph.export()
    types = {n["type"] for n in exported["nodes"]}
    assert {"case", "url", "domain", "brand", "pattern"} <= types
    assert exported["edges"]
    assert exported["note"] == SHARED_INDICATOR_NOTE
    neighbours = graph.neighbours("domain", "example.top")
    assert "case:1" in neighbours["related"]


def test_campaign_clustering_shared_domain():
    graph = ThreatGraph(":memory:")
    _ingest(graph, 1, "https://login-a.example.top/verify")
    _ingest(graph, 2, "https://login-b.example.top/verify")
    _ingest(graph, 3, "https://www.emiratesnbd.com/en",
            text="Your statement is ready")
    campaigns = graph.campaigns(window_days=30)
    assert len(campaigns) == 1
    assert campaigns[0]["case_ids"] == [1, 2]
    assert "domain:example.top" in campaigns[0]["shared_indicators"]
    assert "do not prove a shared attacker" in campaigns[0]["note"]


def test_case_store_persists_graph(tmp_path):
    store = CaseStore(tmp_path / "cases.db")
    for url in ("https://login-a.example.top/verify",
                "https://login-b.example.top/verify"):
        report = analyse(url=url, text="URGENT send OTP now").to_dict()
        store.save_case(report, {"input_kind": "url", "url": url})
    exported = store.graph().export()
    assert any(n["type"] == "domain" and n["value"] == "example.top"
               for n in exported["nodes"])
    campaigns = store.graph().campaigns()
    assert campaigns and campaigns[0]["case_count"] == 2
