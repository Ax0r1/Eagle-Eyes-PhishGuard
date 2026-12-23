"""v6 Part 2: TI sources, graph v6 correlation, unseen evaluation.

All network access is replaced by an injectable fake fetcher; the
parsing/matching/sync code under test is the real code. No test here
asserts an accuracy threshold on the unseen set — it is a measurement
instrument, not a calibration target.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.graph_v6 import (GraphV6, campaign_separated_split,
                          certificate_identity)
from app.threat_graph import ThreatGraph
from app.threat_intel_layer import ThreatIntelService
from app.ti_sources import (MISPSource, OpenPhishSource, PhishTankSource,
                            URLhausSource, lookup_all_sources,
                            sources_status, sync_all)

ROOT = Path(__file__).resolve().parent.parent
TI_ENV = ("OPENPHISH_FEED_URL", "OPENPHISH_API_KEY", "MISP_URL",
          "MISP_API_KEY", "URLHAUS_AUTH_KEY", "PHISHTANK_API_KEY")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in TI_ENV:
        monkeypatch.delenv(name, raising=False)


def fetcher_returning(status=200, body=b"", capture=None):
    def fetch(method, url, headers, payload, timeout):
        if capture is not None:
            capture.update(method=method, url=url, headers=headers,
                           body=payload)
        return status, {}, body
    return fetch


# --------------------------------------------------------------------------- #
# OpenPhish
# --------------------------------------------------------------------------- #
FEED = (b"https://emiratesnbd-secure.example.top/login\n"
        b"https://salik-fines.example.xyz/pay\n# comment\n\n")


def test_openphish_unconfigured_is_honest():
    source = OpenPhishSource()
    result = source.lookup("https://anything.example.com/")
    assert result["status"] == "unconfigured"
    assert result["malicious"] is None
    assert source.active is False
    assert source.sync(ThreatIntelService())["status"] == "unconfigured"


def test_openphish_lookup_hit_miss_and_activation():
    source = OpenPhishSource(fetcher_returning(body=FEED),
                             feed_url="https://feed.example/feed.txt")
    assert source.configured and not source.active
    hit = source.lookup("https://emiratesnbd-secure.example.top/login")
    assert hit["status"] == "ok" and hit["malicious"] is True
    assert hit["source"] == "openphish" and hit["attribution"]
    assert hit["freshness"]["entries"] == 2
    assert source.active is True  # only after a real fetch succeeded
    miss = source.lookup("https://www.emiratesnbd.com/")
    assert miss["status"] == "ok" and miss["malicious"] is False


def test_openphish_error_never_clean():
    source = OpenPhishSource(fetcher_returning(status=503, body=b"down"),
                             feed_url="https://feed.example/feed.txt")
    result = source.lookup("https://x.example.com/")
    assert result["status"] == "error" and result["malicious"] is None
    assert source.active is False


def test_openphish_sync_into_ti_layer_with_provenance():
    service = ThreatIntelService()
    source = OpenPhishSource(fetcher_returning(body=FEED),
                             feed_url="https://feed.example/feed.txt")
    result = source.sync(service)
    assert result["status"] == "ok" and result["accepted"] == 2
    lookup = service.lookup("https://salik-fines.example.xyz/pay")
    assert lookup["malicious"] is True
    assert lookup["evidence"][0]["source"] == "openphish"


# --------------------------------------------------------------------------- #
# MISP
# --------------------------------------------------------------------------- #
MISP_HIT = json.dumps({"response": {"Attribute": [
    {"type": "url", "value": "https://bad.example.top/login",
     "category": "Network activity", "to_ids": True,
     "event_id": "42", "timestamp": "1766000000"},
]}}).encode()


def test_misp_unconfigured_and_hit():
    assert MISPSource().lookup("x")["status"] == "unconfigured"
    capture = {}
    source = MISPSource(fetcher_returning(body=MISP_HIT, capture=capture),
                        base_url="https://misp.example.org", api_key="k")
    result = source.lookup("https://bad.example.top/login")
    assert result["status"] == "ok" and result["malicious"] is True
    assert result["detail"]["event_ids"] == ["42"]
    assert capture["url"].endswith("/attributes/restSearch")
    assert capture["headers"]["Authorization"] == "k"
    assert source.active is True


def test_misp_known_but_not_to_ids_is_not_a_verdict():
    body = json.dumps({"response": {"Attribute": [
        {"type": "domain", "value": "grey.example.com",
         "category": "Other", "to_ids": False, "event_id": "7"}]}}).encode()
    source = MISPSource(fetcher_returning(body=body),
                        base_url="https://misp.example.org", api_key="k")
    result = source.lookup("grey.example.com")
    assert result["status"] == "ok" and result["malicious"] is None


def test_misp_sync_maps_types_and_provenance():
    service = ThreatIntelService()
    source = MISPSource(fetcher_returning(body=MISP_HIT),
                        base_url="https://misp.example.org", api_key="k")
    result = source.sync(service)
    assert result["status"] == "ok" and result["accepted"] == 1
    lookup = service.lookup("https://bad.example.top/login")
    assert lookup["malicious"] is True
    assert lookup["evidence"][0]["source"] == "misp"


# --------------------------------------------------------------------------- #
# URLhaus / PhishTank wrappers
# --------------------------------------------------------------------------- #
def test_urlhaus_wrapper_attribution_freshness():
    assert URLhausSource().lookup("https://x.example/")["malicious"] is None
    body = json.dumps({"query_status": "ok", "threat": "malware_download",
                       "url_status": "online", "tags": ["elf"],
                       "date_added": "2026-12-20 10:00:00 UTC",
                       "reporter": "abuse_ch"}).encode()
    source = URLhausSource(fetcher_returning(body=body), api_key="k")
    result = source.lookup("https://bad.example.top/x")
    assert result["malicious"] is True
    assert "abuse.ch" in result["attribution"]
    assert result["freshness"]["data_as_of"].startswith("2026-12-20")


def test_phishtank_wrapper_requires_verified_valid():
    assert PhishTankSource().lookup("https://x.example/")["status"] \
        == "unconfigured"
    body = json.dumps({"results": {"in_database": True, "verified": True,
                                   "valid": True, "phish_id": 99,
                                   "submission_time": "2026-12-21"}}).encode()
    source = PhishTankSource(fetcher_returning(body=body), api_key="k")
    result = source.lookup("https://bad.example.top/")
    assert result["malicious"] is True
    assert result["detail"]["phish_id"] == 99
    unverified = json.dumps({"results": {"in_database": True,
                                         "verified": False,
                                         "valid": True}}).encode()
    source2 = PhishTankSource(fetcher_returning(body=unverified),
                              api_key="k")
    assert source2.lookup("https://bad.example.top/")["malicious"] is False


def test_lookup_all_sources_records_hits_and_status_honesty():
    service = ThreatIntelService()
    sources = {
        "openphish": OpenPhishSource(fetcher_returning(body=FEED),
                                     feed_url="https://f.example/feed"),
        "misp": MISPSource(),
        "urlhaus": URLhausSource(),
        "phishtank": PhishTankSource(),
    }
    status = sources_status(sources)
    assert status["configured"] == 1 and status["active"] == 0
    out = lookup_all_sources(
        "https://salik-fines.example.xyz/pay", sources=sources,
        service=service)
    assert out["malicious"] is True
    assert out["hit_sources"] == ["openphish"]
    assert out["recorded_into_ti_layer"] == ["openphish"]
    by_name = {r["source"]: r for r in out["results"]}
    assert by_name["misp"]["status"] == "unconfigured"
    assert by_name["misp"]["malicious"] is None
    assert sources_status(sources)["active"] == 1
    sync_results = sync_all(ThreatIntelService(), sources=sources)
    assert {r["source"] for r in sync_results} == {"openphish", "misp"}


# --------------------------------------------------------------------------- #
# Graph v6
# --------------------------------------------------------------------------- #
FINGERPRINT = "a" * 64


def findings(domain, fingerprint=FINGERPRINT, ip="203.0.113.10"):
    return {"domain": domain, "ips": [ip], "tls_issuer": "Example CA",
            "tls_not_before": "Dec 01 00:00:00 2026 GMT",
            "tls_not_after": "Mar 01 00:00:00 2027 GMT",
            "tls_fingerprint_sha256": fingerprint,
            "tls_san": [domain, f"www.{domain}"],
            "tls_self_signed": False, "registrar": "Example Registrar",
            "nameservers": ["ns1.example.net", "ns2.example.net"],
            "domain_age_days": 3}


def test_certificate_identity_strong_and_weak():
    value, strength = certificate_identity(findings("a.example.top"))
    assert (value, strength) == (FINGERPRINT, "strong")
    weak = findings("a.example.top", fingerprint=None)
    value, strength = certificate_identity(weak)
    assert strength == "weak" and value.startswith("weak-")
    assert certificate_identity({"domain": "x.example"}) is None


def test_graph_v6_nodes_and_campaign_correlation():
    graph = ThreatGraph(":memory:")
    v6 = GraphV6(graph)
    now = datetime.now(UTC)
    t1 = now.isoformat()
    t2 = (now + timedelta(hours=2)).isoformat()
    t3 = (now + timedelta(days=20)).isoformat()
    v6.ingest_domain_findings(findings("bank-secure.example.top"),
                              case_id=1, when=t1)
    v6.ingest_sender("Alerts <alerts@bank-secure.example.top>",
                     case_id=1, when=t1)
    v6.ingest_indicators({"phone": ["+971500000001"],
                          "hash": ["b" * 64]}, case_id=1, when=t1)
    # Case 2: different domain, same certificate + IP + phone, 2h later.
    v6.ingest_domain_findings(findings("bank-verify.example.xyz"),
                              case_id=2, when=t2)
    v6.ingest_indicators({"phone": ["+971500000001"]}, case_id=2, when=t2)
    # Case 3: unrelated infrastructure, far in time.
    v6.ingest_domain_findings(
        findings("unrelated.example.org", fingerprint="c" * 64,
                 ip="198.51.100.7"), case_id=3, when=t3)

    exported = graph.export()
    types = {n["type"] for n in exported["nodes"]}
    assert {"certificate", "issuer", "registrar", "nameserver",
            "sender", "phone", "hash", "domain", "ip"} <= types
    cert = next(n for n in exported["nodes"] if n["type"] == "certificate"
                and n["value"] == FINGERPRINT)
    assert cert["metadata"]["identity_strength"] == "strong"
    assert cert["metadata"]["san"]

    campaigns = v6.campaigns_v2()
    assert len(campaigns) == 1
    campaign = campaigns[0]
    assert campaign["case_ids"] == [1, 2]
    assert campaign["score"] >= 30
    joined = " ".join(campaign["evidence"])
    assert "shared certificate" in joined
    assert "shared ip" in joined
    assert "temporal proximity" in joined
    assert "do not prove a shared attacker" in campaign["note"]


def test_temporal_proximity_alone_never_links():
    graph = ThreatGraph(":memory:")
    v6 = GraphV6(graph)
    now = datetime.now(UTC).isoformat()
    v6.ingest_domain_findings(
        findings("one.example.top", fingerprint="d" * 64,
                 ip="203.0.113.1"), case_id=1, when=now)
    other = findings("two.example.org", fingerprint="e" * 64,
                     ip="198.51.100.9")
    other.update({"tls_issuer": "Other CA", "registrar": "Other Reg",
                  "nameservers": ["ns.other.example"]})
    v6.ingest_domain_findings(other, case_id=2, when=now)
    assert v6.campaigns_v2() == []


def test_campaign_separated_split_has_no_overlap():
    cases = [{"id": f"c{i}", "campaign": f"camp-{i % 5}"}
             for i in range(40)]
    split = campaign_separated_split(cases, test_fraction=0.4)
    assert split["campaign_overlap"] == []
    assert len(split["train"]) + len(split["test"]) == 40
    # Deterministic: same input, same split.
    again = campaign_separated_split(cases, test_fraction=0.4)
    assert [c["id"] for c in split["test"]] == \
        [c["id"] for c in again["test"]]


# --------------------------------------------------------------------------- #
# Unseen evaluation set integrity (no accuracy assertions)
# --------------------------------------------------------------------------- #
def test_unseen_set_integrity_and_measurement():
    unseen = json.loads((ROOT / "data/eval_unseen.json")
                        .read_text(encoding="utf-8"))
    curated = json.loads((ROOT / "data/eval_cases.json")
                         .read_text(encoding="utf-8"))
    cases = unseen["cases"]
    assert len(cases) >= 40
    assert len({c["id"] for c in cases}) == len(cases)
    assert not ({c["id"] for c in cases}
                & {c["id"] for c in curated["cases"]})
    assert all(c.get("campaign") for c in cases)
    labels = {c["label"] for c in cases}
    assert labels == {"phishing", "suspicious", "benign"}

    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "evaluate_unseen", ROOT / "scripts/evaluate_unseen.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.run_unseen()
    assert result["total"] == len(cases)
    assert 0.0 <= result["accuracy"] <= 1.0
    assert result["campaign_split"]["campaign_overlap"] == []
    assert result["per_campaign"]


def test_defanged_url_text_does_not_crash_analysis():
    from app.orchestrator import Orchestrator
    from app.schemas import AnalysisRequest
    request = AnalysisRequest.from_dict(
        {"text": "pay here https://post-redelivery[.]example[.]top/slot"})
    request.use_llm = False
    report = Orchestrator().analyse(request)  # must not raise
    assert report.verdict.value in ("phishing", "suspicious", "benign")
