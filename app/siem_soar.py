"""SIEM / SOAR integration adapters (v5).

Adapters: generic HMAC-signed webhook, Splunk HEC, Elastic bulk
(NDJSON over HTTP or to file), syslog CEF formatter, and a generic
SOAR action webhook. Payload builders are pure functions testable
without network; delivery is env-configured and reports honest
``unconfigured`` / ``error`` / ``ok`` states — never fake success.

Env: SIEM_WEBHOOK_URL / SIEM_WEBHOOK_SECRET, SPLUNK_HEC_URL /
SPLUNK_HEC_TOKEN, ELASTIC_URL / ELASTIC_API_KEY / ELASTIC_INDEX,
SOAR_WEBHOOK_URL / SOAR_WEBHOOK_SECRET.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_TIMEOUT = float(os.environ.get("PHISHGUARD_SIEM_TIMEOUT", "8"))
_SEVERITY = {"phishing": 9, "suspicious": 6, "benign": 2}


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def event_from_report(report: dict[str, Any],
                      case: dict[str, Any] | None = None) -> dict[str, Any]:
    case = case or {}
    verdict = str(report.get("verdict", "unknown"))
    return {
        "timestamp": report.get("analysis_timestamp") or _now_iso(),
        "source": "eagle-eyes-phishguard",
        "event_type": "phishing_analysis",
        "case_id": case.get("id"),
        "verdict": verdict,
        "score": report.get("score", 0),
        "severity": report.get("severity", ""),
        "confidence": report.get("confidence"),
        "recommended_action": report.get("recommended_action", ""),
        "channel": report.get("channel", ""),
        "summary": report.get("summary", ""),
        "indicators": report.get("indicators", {}),
        "evidence": [{"code": e.get("code"), "agent": e.get("agent"),
                      "points": e.get("points"), "title": e.get("title")}
                     for e in report.get("evidence", [])],
    }


def sign_payload(body: bytes, secret: str, timestamp: int | None = None) -> dict:
    """HMAC-SHA256 signature headers (timestamp-bound, replay-resistant)."""
    ts = int(timestamp if timestamp is not None else time.time())
    mac = hmac.new(secret.encode(), f"{ts}.".encode() + body,
                   hashlib.sha256).hexdigest()
    return {"X-PhishGuard-Timestamp": str(ts),
            "X-PhishGuard-Signature": f"sha256={mac}"}


def verify_signature(body: bytes, secret: str, timestamp: str,
                     signature: str, max_age: int = 300) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(time.time() - ts) > max_age:
        return False
    expected = sign_payload(body, secret, ts)["X-PhishGuard-Signature"]
    return hmac.compare_digest(expected, signature or "")


def _deliver(url: str, body: bytes, headers: dict) -> dict:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            return {"status": "ok", "http_status": resp.status,
                    "response": resp.read().decode(errors="replace")[:300]}
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": type(exc).__name__,
                "detail": str(exc)[:200]}


class WebhookAdapter:
    name = "webhook"
    env_url = "SIEM_WEBHOOK_URL"
    env_secret = "SIEM_WEBHOOK_SECRET"

    def __init__(self, url: str = "", secret: str = ""):
        self.url = url or os.environ.get(self.env_url, "")
        self.secret = secret or os.environ.get(self.env_secret, "")

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def status(self) -> dict:
        return {"name": self.name, "configured": self.configured,
                "signed": bool(self.secret),
                "env": [self.env_url, self.env_secret]}

    def build(self, event: dict) -> tuple[bytes, dict]:
        body = json.dumps(event, ensure_ascii=False).encode()
        headers = {"Content-Type": "application/json"}
        if self.secret:
            headers.update(sign_payload(body, self.secret))
        return body, headers

    def send(self, event: dict, dry_run: bool = False) -> dict:
        body, headers = self.build(event)
        if dry_run:
            return {"status": "dry_run", "adapter": self.name,
                    "url": self.url or None, "headers": headers,
                    "body": body.decode()}
        if not self.configured:
            return {"status": "unconfigured", "adapter": self.name,
                    "detail": f"{self.env_url} is not set"}
        result = _deliver(self.url, body, headers)
        result["adapter"] = self.name
        return result


class SoarWebhookAdapter(WebhookAdapter):
    name = "soar_webhook"
    env_url = "SOAR_WEBHOOK_URL"
    env_secret = "SOAR_WEBHOOK_SECRET"

    def build_action(self, report: dict, case: dict | None = None) -> dict:
        event = event_from_report(report, case)
        action = str(report.get("recommended_action", "warn"))
        return {"action": action, "requires_human_approval":
                action in ("quarantine", "block", "report"),
                "event": event}

    def send_action(self, report: dict, case: dict | None = None,
                    dry_run: bool = False) -> dict:
        return self.send(self.build_action(report, case), dry_run=dry_run)


class SplunkHECAdapter:
    name = "splunk_hec"

    def __init__(self, url: str = "", token: str = ""):
        self.url = url or os.environ.get("SPLUNK_HEC_URL", "")
        self.token = token or os.environ.get("SPLUNK_HEC_TOKEN", "")
        self.index = os.environ.get("SPLUNK_INDEX", "phishguard")

    @property
    def configured(self) -> bool:
        return bool(self.url and self.token)

    def status(self) -> dict:
        return {"name": self.name, "configured": self.configured,
                "env": ["SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN"]}

    def build(self, event: dict) -> tuple[bytes, dict]:
        payload = {"time": int(time.time()), "host": "phishguard",
                   "source": "eagle-eyes-phishguard",
                   "sourcetype": "phishguard:analysis",
                   "index": self.index, "event": event}
        return (json.dumps(payload).encode(),
                {"Content-Type": "application/json",
                 "Authorization": f"Splunk {self.token}"})

    def send(self, event: dict, dry_run: bool = False) -> dict:
        body, headers = self.build(event)
        if dry_run:
            return {"status": "dry_run", "adapter": self.name,
                    "body": body.decode()}
        if not self.configured:
            return {"status": "unconfigured", "adapter": self.name,
                    "detail": "SPLUNK_HEC_URL/SPLUNK_HEC_TOKEN not set"}
        result = _deliver(self.url, body, headers)
        result["adapter"] = self.name
        return result


class ElasticBulkAdapter:
    name = "elastic_bulk"

    def __init__(self, url: str = "", api_key: str = "", index: str = ""):
        self.url = (url or os.environ.get("ELASTIC_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("ELASTIC_API_KEY", "")
        self.index = index or os.environ.get("ELASTIC_INDEX", "phishguard")

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def status(self) -> dict:
        return {"name": self.name, "configured": self.configured,
                "env": ["ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_INDEX"]}

    def build_ndjson(self, events: list[dict]) -> str:
        lines: list[str] = []
        for event in events:
            lines.append(json.dumps({"index": {"_index": self.index}}))
            doc = dict(event)
            doc["@timestamp"] = event.get("timestamp") or _now_iso()
            lines.append(json.dumps(doc, ensure_ascii=False))
        return "\n".join(lines) + "\n"

    def write_file(self, events: list[dict], path: str | Path) -> dict:
        Path(path).write_text(self.build_ndjson(events), encoding="utf-8")
        return {"status": "ok", "adapter": self.name, "path": str(path),
                "events": len(events)}

    def send(self, events: list[dict], dry_run: bool = False) -> dict:
        body = self.build_ndjson(events).encode()
        if dry_run:
            return {"status": "dry_run", "adapter": self.name,
                    "body": body.decode()}
        if not self.configured:
            return {"status": "unconfigured", "adapter": self.name,
                    "detail": "ELASTIC_URL is not set"}
        headers = {"Content-Type": "application/x-ndjson"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        result = _deliver(f"{self.url}/_bulk", body, headers)
        result["adapter"] = self.name
        return result


def _cef_escape(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace(
        "\n", " ").replace("\r", " ")


def cef_format(event: dict) -> str:
    """CEF:0 line for syslog forwarders (ArcSight/QRadar/Splunk)."""
    verdict = str(event.get("verdict", "unknown"))
    severity = _SEVERITY.get(verdict, 5)
    indicators = event.get("indicators") or {}
    urls = indicators.get("urls") or []
    ext = {
        "cs1": verdict, "cs1Label": "verdict",
        "cn1": event.get("score", 0), "cn1Label": "riskScore",
        "act": event.get("recommended_action", ""),
        "msg": event.get("summary", ""),
        "request": urls[0] if urls else "",
        "externalId": event.get("case_id") or "",
        "rt": event.get("timestamp", ""),
    }
    ext_str = " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v != "")
    return (f"CEF:0|EagleEyes|PhishGuard|5.0|phishing_analysis|"
            f"Phishing analysis {verdict}|{severity}|{ext_str}")


def adapters_status() -> dict:
    adapters = [WebhookAdapter(), SoarWebhookAdapter(), SplunkHECAdapter(),
                ElasticBulkAdapter()]
    return {"adapters": [a.status() for a in adapters],
            "cef": {"name": "syslog_cef", "configured": True,
                    "detail": "formatter only; forward via your syslog agent"}}


def dispatch(report: dict, case: dict | None = None,
             dry_run: bool = False) -> list[dict]:
    """Send one analysis event to every configured adapter."""
    event = event_from_report(report, case)
    return [
        WebhookAdapter().send(event, dry_run=dry_run),
        SoarWebhookAdapter().send_action(report, case, dry_run=dry_run),
        SplunkHECAdapter().send(event, dry_run=dry_run),
        ElasticBulkAdapter().send([event], dry_run=dry_run),
        {"status": "ok", "adapter": "syslog_cef", "line": cef_format(event)},
    ]
