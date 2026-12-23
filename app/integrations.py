"""External threat-intelligence adapters (URLhaus, PhishTank,
Google Safe Browsing, VirusTotal).

Honesty contract: an adapter without its API key reports
``configured: False`` and its lookup returns ``status: "unconfigured"``
— never a fabricated verdict. Lookups use stdlib urllib with short
timeouts; network/HTTP failures return ``status: "error"`` with the
reason, never "clean".

Keys come from the environment only:
  URLHAUS_AUTH_KEY, PHISHTANK_API_KEY, GOOGLE_SAFE_BROWSING_API_KEY
  (or GSB_API_KEY), VIRUSTOTAL_API_KEY (or VT_API_KEY).
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_TIMEOUT = float(os.environ.get("PHISHGUARD_INTEGRATION_TIMEOUT", "6"))


def _env(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _post_json(url: str, payload: dict, headers: dict | None = None) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST")
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read().decode() or "{}")


def _post_form(url: str, fields: dict, headers: dict | None = None) -> dict:
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(fields).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 **(headers or {})}, method="POST")
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read().decode() or "{}")


def _get_json(url: str, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.loads(resp.read().decode() or "{}")


class Adapter:
    name = "base"
    env_names: tuple[str, ...] = ()
    docs = ""

    @property
    def api_key(self) -> str:
        return _env(*self.env_names)

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def status(self) -> dict:
        return {"name": self.name, "configured": self.configured,
                "env": list(self.env_names), "docs": self.docs}

    def lookup_url(self, url: str) -> dict:
        if not self.configured:
            return {"provider": self.name, "status": "unconfigured",
                    "malicious": None}
        try:
            return self._lookup(url)
        except Exception as exc:  # noqa: BLE001 - report, never fake clean
            return {"provider": self.name, "status": "error",
                    "malicious": None, "error": type(exc).__name__}

    def _lookup(self, url: str) -> dict:  # pragma: no cover - overridden
        raise NotImplementedError


class URLhausAdapter(Adapter):
    name = "urlhaus"
    env_names = ("URLHAUS_AUTH_KEY",)
    docs = "https://urlhaus-api.abuse.ch/"

    def _lookup(self, url: str) -> dict:
        data = _post_form("https://urlhaus-api.abuse.ch/v1/url/",
                          {"url": url},
                          {"Auth-Key": self.api_key})
        found = data.get("query_status") == "ok"
        return {"provider": self.name, "status": "ok", "malicious": found,
                "detail": {"threat": data.get("threat"),
                           "url_status": data.get("url_status")}}


class PhishTankAdapter(Adapter):
    name = "phishtank"
    env_names = ("PHISHTANK_API_KEY",)
    docs = "https://phishtank.org/api_info.php"

    def _lookup(self, url: str) -> dict:
        data = _post_form("https://checkurl.phishtank.com/checkurl/",
                          {"url": url, "format": "json",
                           "app_key": self.api_key})
        results = data.get("results", {})
        in_db = bool(results.get("in_database"))
        verified = bool(results.get("verified"))
        return {"provider": self.name, "status": "ok",
                "malicious": in_db and verified,
                "detail": {"in_database": in_db, "verified": verified,
                           "valid": results.get("valid")}}


class GoogleSafeBrowsingAdapter(Adapter):
    name = "google_safe_browsing"
    env_names = ("GOOGLE_SAFE_BROWSING_API_KEY", "GSB_API_KEY")
    docs = "https://developers.google.com/safe-browsing/v4/lookup-api"

    def _lookup(self, url: str) -> dict:
        endpoint = ("https://safebrowsing.googleapis.com/v4/threatMatches:find"
                    f"?key={urllib.parse.quote(self.api_key)}")
        data = _post_json(endpoint, {
            "client": {"clientId": "eagle-eyes-phishguard",
                       "clientVersion": "4.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING",
                                "UNWANTED_SOFTWARE",
                                "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        })
        matches = data.get("matches", [])
        return {"provider": self.name, "status": "ok",
                "malicious": bool(matches),
                "detail": {"threat_types": [m.get("threatType")
                                            for m in matches]}}


class VirusTotalAdapter(Adapter):
    name = "virustotal"
    env_names = ("VIRUSTOTAL_API_KEY", "VT_API_KEY")
    docs = "https://docs.virustotal.com/reference/url-info"

    def _lookup(self, url: str) -> dict:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            data = _get_json(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                             {"x-apikey": self.api_key})
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {"provider": self.name, "status": "ok",
                        "malicious": False,
                        "detail": {"note": "URL not in VirusTotal corpus"}}
            raise
        stats = (data.get("data", {}).get("attributes", {})
                 .get("last_analysis_stats", {}))
        malicious = int(stats.get("malicious", 0))
        return {"provider": self.name, "status": "ok",
                "malicious": malicious > 0,
                "detail": {"malicious_engines": malicious,
                           "suspicious_engines": int(stats.get("suspicious", 0)),
                           "harmless_engines": int(stats.get("harmless", 0))}}


ADAPTERS: dict[str, Adapter] = {
    a.name: a for a in (URLhausAdapter(), PhishTankAdapter(),
                        GoogleSafeBrowsingAdapter(), VirusTotalAdapter())
}


def integrations_status() -> dict[str, Any]:
    providers = [a.status() for a in ADAPTERS.values()]
    return {"providers": providers,
            "configured": sum(1 for p in providers if p["configured"]),
            "total": len(providers)}


def lookup_all(url: str) -> list[dict]:
    return [a.lookup_url(url) for a in ADAPTERS.values()]
