"""Opt-in domain intelligence: DNS, TLS certificate and RDAP age checks.

Defensive by construction:

- The suspicious page itself is **never fetched**. The only network
  operations are DNS resolution, a TLS handshake to port 443 (no HTTP
  request is sent), and an RDAP lookup against the fixed host
  ``rdap.org``.
- SSRF safety: IP-literal hosts, ``localhost`` and internal suffixes are
  rejected up front, and the TLS connection is made to a DNS-validated
  *public* IP address (not re-resolved by name), so a domain cannot
  bounce the checker onto a private/loopback/reserved address.
- Every stage has a strict timeout and degrades to a note on failure;
  :func:`inspect_domain` never raises.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime

RDAP_BASE = "https://rdap.org/domain/"
MAX_RDAP_BYTES = 262_144
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_BLOCKED_SUFFIXES = (".local", ".internal", ".intranet", ".home", ".lan",
                     ".localhost", ".invalid", ".test", ".example")


@dataclass(slots=True)
class DomainFindings:
    """Structured result of inspecting one domain. ``None`` = unknown."""

    domain: str
    dns_resolves: bool | None = None
    ips: list[str] = field(default_factory=list)
    tls_present: bool | None = None
    tls_issuer: str | None = None
    tls_not_before: str | None = None
    tls_not_after: str | None = None
    tls_expired: bool | None = None
    tls_self_signed: bool | None = None
    tls_cert_age_days: int | None = None
    tls_fingerprint_sha256: str | None = None
    tls_san: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    registered_on: str | None = None
    domain_age_days: int | None = None
    registrar: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


def _is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def validate_domain(domain: str) -> str | None:
    """Return the normalised domain, or ``None`` if it must not be checked."""
    host = (domain or "").strip().lower().strip(".")
    if not host or host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        return None
    try:
        ipaddress.ip_address(host)
        return None  # IP literals are handled by the URL agent, not here.
    except ValueError:
        pass
    return host if _DOMAIN_RE.match(host) else None


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #
def _resolve(host: str, findings: DomainFindings) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        findings.dns_resolves = False
        findings.notes.append(f"DNS resolution failed: {type(exc).__name__}")
        return []
    ips = list(dict.fromkeys(info[4][0] for info in infos))
    findings.dns_resolves = bool(ips)
    findings.ips = ips
    return ips


# --------------------------------------------------------------------------- #
# TLS certificate (handshake only — no HTTP request is ever sent)
# --------------------------------------------------------------------------- #
def _parse_cert_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def _issuer_name(cert: dict) -> str | None:
    for rdn in cert.get("issuer", ()):  # tuple of ((key, value), ...) tuples
        for key, value in rdn:
            if key in ("organizationName", "commonName"):
                return str(value)
    return None


def _inspect_tls(host: str, ips: list[str], findings: DomainFindings,
                 timeout: float, now: datetime) -> None:
    public = [ip for ip in ips if _is_public_ip(ip)]
    if not public:
        findings.notes.append(
            "TLS check skipped: domain resolves only to non-public addresses")
        return
    # Connect to the validated IP, not the name, to defeat DNS rebinding.
    target = public[0]
    family = socket.AF_INET6 if ":" in target else socket.AF_INET

    def handshake(context: ssl.SSLContext) -> tuple[dict, bytes]:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((target, 443))
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert() or {}, tls.getpeercert(binary_form=True) or b""

    try:
        cert, der = handshake(ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        # Expired / self-signed / wrong-host certificates land here. Confirm
        # TLS exists with an unverified handshake, but never trust it.
        message = str(exc).lower()
        findings.tls_present = True
        findings.tls_expired = "expired" in message
        findings.tls_self_signed = (
            "self-signed" in message or "self signed" in message
            or "unable to get local issuer" in message)
        findings.notes.append(
            f"TLS certificate failed verification: {exc.verify_message or exc}")
        try:
            handshake(ssl._create_unverified_context())
        except (OSError, ssl.SSLError):
            findings.tls_present = False
        return
    except (OSError, ssl.SSLError) as exc:
        findings.tls_present = False
        findings.notes.append(f"TLS handshake failed: {type(exc).__name__}")
        return

    findings.tls_present = True
    findings.tls_expired = False
    findings.tls_self_signed = False
    findings.tls_issuer = _issuer_name(cert)
    if der:
        findings.tls_fingerprint_sha256 = hashlib.sha256(der).hexdigest()
    findings.tls_san = [str(v).lower() for kind, v
                        in cert.get("subjectAltName", ()) if kind == "DNS"]
    findings.tls_not_before = cert.get("notBefore")
    findings.tls_not_after = cert.get("notAfter")
    issued = _parse_cert_time(findings.tls_not_before or "")
    if issued is not None:
        findings.tls_cert_age_days = max(0, (now - issued).days)


# --------------------------------------------------------------------------- #
# RDAP registration age (fixed https host; the domain is only a path segment)
# --------------------------------------------------------------------------- #
def _parse_rdap(payload: dict, findings: DomainFindings, now: datetime) -> None:
    for event in payload.get("events", []) or []:
        if event.get("eventAction") == "registration":
            raw = str(event.get("eventDate", ""))
            findings.registered_on = raw or None
            try:
                registered = datetime.fromisoformat(raw)
            except ValueError:
                registered = None
            if registered is not None:
                if registered.tzinfo is None:
                    registered = registered.replace(tzinfo=UTC)
                findings.domain_age_days = max(0, (now - registered).days)
    findings.nameservers = sorted({
        str(ns.get("ldhName", "")).lower().strip(".")
        for ns in payload.get("nameservers", []) or []
        if isinstance(ns, dict) and ns.get("ldhName")})
    for entity in payload.get("entities", []) or []:
        if "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray") or []
        if len(vcard) == 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if len(item) >= 4 and item[0] == "fn":
                    findings.registrar = str(item[3])
                    return


def _inspect_rdap(host: str, findings: DomainFindings, timeout: float,
                  now: datetime) -> None:
    url = RDAP_BASE + urllib.parse.quote(host, safe="")
    request = urllib.request.Request(
        url, headers={"Accept": "application/rdap+json",
                      "User-Agent": "Eagle-Eyes-PhishGuard/0.3 (defensive)"})
    try:
        # Fixed https://rdap.org host — the checked domain is never fetched.
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RDAP_BYTES)
        _parse_rdap(json.loads(raw.decode("utf-8", "replace")), findings, now)
        if findings.domain_age_days is None:
            findings.notes.append("RDAP returned no registration date")
    except Exception as exc:  # noqa: BLE001 - intel must never crash analysis
        findings.notes.append(f"RDAP lookup unavailable: {type(exc).__name__}")


def inspect_domain(domain: str, timeout: float = 5.0,
                   now: datetime | None = None) -> DomainFindings:
    """Inspect one domain. Never raises; failures become notes."""
    moment = now or datetime.now(UTC)
    host = validate_domain(domain)
    if host is None:
        return DomainFindings(
            domain=(domain or "").strip().lower(),
            notes=["Domain intelligence skipped: not a public domain name"])
    findings = DomainFindings(domain=host)
    try:
        ips = _resolve(host, findings)
        if ips:
            _inspect_tls(host, ips, findings, timeout, moment)
        _inspect_rdap(host, findings, timeout, moment)
    except Exception as exc:  # noqa: BLE001 - last-resort guard
        findings.notes.append(f"Domain intelligence error: {type(exc).__name__}")
    return findings
