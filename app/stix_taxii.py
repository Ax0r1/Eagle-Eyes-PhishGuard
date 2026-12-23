"""STIX 2.1 bundle building/import and TAXII 2.1 client (v5).

Builds on the existing bundle exporter in :mod:`app.report_export`,
adding observed-data (SCOs), relationships and indicator confidence.
The TAXII client speaks the real TAXII 2.1 HTTP API (discovery, API
roots, collections, objects GET/POST) via stdlib urllib. Without
``TAXII_BASE_URL`` it reports ``unconfigured`` — never fake success.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime
from typing import Any

from .report_export import _indicators, _pattern_escape, _stix_id
from .threat_intel_layer import Indicator, ThreatIntelService, parse_feed

TAXII_MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA = "application/stix+json;version=2.1"
_TIMEOUT = float(os.environ.get("PHISHGUARD_TAXII_TIMEOUT", "10"))


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def build_bundle(report: dict[str, Any],
                 case: dict[str, Any] | None = None) -> dict[str, Any]:
    """STIX 2.1 bundle: identity, indicators, observed-data SCOs,
    relationships and a report object referencing all of them."""
    case = case or {}
    created = case.get("created_at") or _now()
    verdict = str(report.get("verdict", "unknown"))
    score = int(report.get("score", 0) or 0)
    confidence = int(round(float(report.get("confidence", 0.5)) * 100))
    seed = f"phishguard-case-{case.get('id', 'adhoc')}-{created}"
    identity_id = _stix_id("identity", "eagle-eyes-phishguard")
    objects: list[dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": created, "modified": created,
        "name": "Eagle-Eyes-PhishGuard", "identity_class": "system",
    }]
    indicators = _indicators(report)
    refs: list[str] = []
    sco_refs: list[str] = []

    def add_indicator(kind: str, value: str, pattern: str) -> str:
        oid = _stix_id("indicator", f"{seed}-{kind}-{value}")
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": oid,
            "created": created, "modified": created,
            "created_by_ref": identity_id, "confidence": confidence,
            "name": f"Suspicious {kind} ({verdict}, score {score})",
            "description": str(report.get("summary", "")),
            "indicator_types": ["malicious-activity"],
            "pattern": pattern, "pattern_type": "stix",
            "valid_from": created, "labels": ["phishing", verdict],
        })
        refs.append(oid)
        return oid

    for url in indicators.get("urls", []):
        iid = add_indicator("url", url, f"[url:value = '{_pattern_escape(url)}']")
        sco_id = _stix_id("url", f"{seed}-sco-{url}")
        objects.append({"type": "url", "spec_version": "2.1", "id": sco_id,
                        "value": url})
        sco_refs.append(sco_id)
        objects.append({
            "type": "relationship", "spec_version": "2.1",
            "id": _stix_id("relationship", f"{iid}-indicates-{sco_id}"),
            "created": created, "modified": created,
            "created_by_ref": identity_id,
            "relationship_type": "indicates",
            "source_ref": iid, "target_ref": sco_id,
            "description": "Indicator matches observed URL",
        })
        refs.append(objects[-1]["id"])
    for domain in indicators.get("domains", []):
        add_indicator("domain", domain,
                      f"[domain-name:value = '{_pattern_escape(domain)}']")
    for ip in indicators.get("ips", []):
        kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
        add_indicator(kind, ip, f"[{kind}:value = '{_pattern_escape(ip)}']")
    for email in indicators.get("emails", []):
        add_indicator("email", email,
                      f"[email-addr:value = '{_pattern_escape(email)}']")

    if sco_refs:
        obs_id = _stix_id("observed-data", seed)
        objects.append({
            "type": "observed-data", "spec_version": "2.1", "id": obs_id,
            "created": created, "modified": created,
            "created_by_ref": identity_id,
            "first_observed": created, "last_observed": created,
            "number_observed": 1, "object_refs": sco_refs,
        })
        refs.append(obs_id)

    report_id = _stix_id("report", seed)
    objects.append({
        "type": "report", "spec_version": "2.1", "id": report_id,
        "created": created, "modified": created,
        "created_by_ref": identity_id, "confidence": confidence,
        "name": f"Eagle-Eyes-PhishGuard case {case.get('id', '')} — {verdict}",
        "description": str(report.get("summary", "")),
        "published": created, "object_refs": refs or [identity_id],
        "labels": ["phishing", verdict],
        "report_types": ["threat-report"],
    })
    return {"type": "bundle", "id": _stix_id("bundle", seed),
            "objects": objects}


def validate_bundle(bundle: dict[str, Any]) -> list[str]:
    """Structural STIX 2.1 checks; returns list of problems (empty=ok)."""
    problems: list[str] = []
    if bundle.get("type") != "bundle":
        problems.append("root type is not bundle")
    if not str(bundle.get("id", "")).startswith("bundle--"):
        problems.append("bundle id malformed")
    ids: set[str] = set()
    for obj in bundle.get("objects", []):
        oid = str(obj.get("id", ""))
        if "--" not in oid:
            problems.append(f"object id malformed: {oid!r}")
            continue
        try:
            uuid.UUID(oid.split("--", 1)[1])
        except ValueError:
            problems.append(f"object id not a UUID: {oid}")
        if oid in ids:
            problems.append(f"duplicate object id: {oid}")
        ids.add(oid)
        if obj.get("type") not in ("url",) and obj.get("spec_version") != "2.1":
            problems.append(f"{oid} missing spec_version 2.1")
        if obj.get("type") == "indicator" and not obj.get("pattern"):
            problems.append(f"{oid} indicator without pattern")
    for obj in bundle.get("objects", []):
        for ref_field in ("source_ref", "target_ref", "created_by_ref"):
            ref = obj.get(ref_field)
            if ref and ref not in ids:
                problems.append(f"{obj.get('id')} dangling {ref_field}: {ref}")
        for ref in obj.get("object_refs", []) or []:
            if ref not in ids:
                problems.append(f"{obj.get('id')} dangling object_ref: {ref}")
    return problems


def import_bundle(bundle: dict[str, Any], service: ThreatIntelService,
                  source: str = "stix-import") -> dict:
    """Feed a STIX bundle's indicators into the TI layer."""
    indicators, rejected = parse_feed(json.dumps(bundle), "json")
    result = service.ingest(indicators, source)
    result["rejected"] = rejected
    result["bundle_id"] = bundle.get("id")
    return result


class TaxiiClient:
    """TAXII 2.1 client. Env: TAXII_BASE_URL, TAXII_API_KEY (Bearer)
    or TAXII_USERNAME/TAXII_PASSWORD (Basic), TAXII_COLLECTION_ID."""

    def __init__(self, base_url: str = "", api_key: str = ""):
        self.base_url = (base_url or os.environ.get("TAXII_BASE_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("TAXII_API_KEY", "")
        self.username = os.environ.get("TAXII_USERNAME", "")
        self.password = os.environ.get("TAXII_PASSWORD", "")
        self.collection_id = os.environ.get("TAXII_COLLECTION_ID", "")

    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    def status(self) -> dict:
        return {"name": "taxii", "configured": self.configured,
                "base_url": self.base_url or None,
                "collection_id": self.collection_id or None,
                "env": ["TAXII_BASE_URL", "TAXII_API_KEY",
                        "TAXII_COLLECTION_ID"]}

    def _request(self, path: str, method: str = "GET",
                 payload: dict | None = None) -> dict:
        if not self.configured:
            return {"status": "unconfigured", "malicious": None,
                    "detail": "TAXII_BASE_URL is not set"}
        headers = {"Accept": TAXII_MEDIA}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        elif self.username:
            token = base64.b64encode(
                f"{self.username}:{self.password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = STIX_MEDIA
        req = urllib.request.Request(self.base_url + path, data=data,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
                body = resp.read().decode() or "{}"
                return {"status": "ok", "http_status": resp.status,
                        "data": json.loads(body)}
        except Exception as exc:  # noqa: BLE001 - honest error state
            return {"status": "error", "error": type(exc).__name__,
                    "detail": str(exc)[:200]}

    def discovery(self) -> dict:
        return self._request("/taxii2/")

    def collections(self, api_root: str = "") -> dict:
        root = (api_root or "/api1").rstrip("/")
        return self._request(f"{root}/collections/")

    def get_objects(self, collection_id: str = "", api_root: str = "",
                    limit: int = 100) -> dict:
        cid = collection_id or self.collection_id
        if self.configured and not cid:
            return {"status": "error", "error": "no collection id",
                    "detail": "set TAXII_COLLECTION_ID or pass collection_id"}
        root = (api_root or "/api1").rstrip("/")
        return self._request(
            f"{root}/collections/{urllib.parse.quote(cid)}/objects/"
            f"?limit={int(limit)}")

    def publish_bundle(self, bundle: dict, collection_id: str = "",
                       api_root: str = "") -> dict:
        cid = collection_id or self.collection_id
        if self.configured and not cid:
            return {"status": "error", "error": "no collection id",
                    "detail": "set TAXII_COLLECTION_ID or pass collection_id"}
        root = (api_root or "/api1").rstrip("/")
        return self._request(
            f"{root}/collections/{urllib.parse.quote(cid)}/objects/",
            method="POST", payload=bundle)

    def pull_into(self, service: ThreatIntelService, collection_id: str = "",
                  api_root: str = "") -> dict:
        """Fetch objects from a collection and ingest into TI layer."""
        result = self.get_objects(collection_id, api_root)
        if result.get("status") != "ok":
            return result
        bundle = result.get("data", {})
        if bundle.get("type") != "bundle":
            bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
                      "objects": bundle.get("objects", [])}
        ingest = import_bundle(bundle, service, source="taxii")
        return {"status": "ok", "ingest": ingest}
