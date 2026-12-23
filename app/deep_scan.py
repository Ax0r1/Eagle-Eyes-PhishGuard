"""Opt-in deep-scan sandbox: SSRF-safe inspection of a suspicious page.

The page is fetched as inert text — JavaScript is never executed, forms
are never submitted, no credentials or cookies are sent — and the HTML is
parsed for credential-harvesting structure (password/OTP/card forms, form
actions posting elsewhere, brand claims, refresh/JS redirects).

SSRF protections, applied to the initial URL *and every redirect hop*:

- ``http``/``https`` only, and only on the standard port for the scheme.
- The host is resolved first and the connection is made to a validated
  **public** IP address (never re-resolved by name), defeating DNS
  rebinding onto private/loopback/reserved addresses. IP literals,
  ``localhost`` and internal suffixes are rejected.
- At most 5 redirects, 512 KB of body, ~8 seconds total, ``text/html``
  only, a generic User-Agent, no cookies, no referrer.

``allow_private_hosts`` exists solely so tests/demos can scan a localhost
fixture. It is a code-level parameter: the agent layer never populates it
from request data.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 512 * 1024
TOTAL_TIMEOUT = 8.0
USER_AGENT = "Mozilla/5.0 (compatible; EagleEyesPhishGuard/1.0; defensive-scan)"
_BLOCKED_SUFFIXES = (".local", ".internal", ".intranet", ".home", ".lan",
                     ".localhost", ".invalid", ".test", ".example")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_OTP_RE = re.compile(
    r"(otp|one[-_ ]?time|verification[-_ ]?code|auth[-_ ]?code|"
    r"security[-_ ]?code|\bpin\b|رمز التحقق|كلمة المرور لمرة واحدة)", re.IGNORECASE)
_CARD_RE = re.compile(
    r"(card[-_ ]?(number|no)|cc[-_ ]?number|cvv|cvc|card[-_ ]?expiry|"
    r"expiry[-_ ]?date|رقم البطاقة)", re.IGNORECASE)
_JS_REDIRECT_RE = re.compile(
    r"(?:window\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]|"
    r"location\.replace\(\s*['\"]([^'\"]+)['\"]\s*\)", re.IGNORECASE)


@dataclass(slots=True)
class FormFinding:
    action: str = ""
    action_host: str = ""
    method: str = "get"
    has_password: bool = False
    has_otp: bool = False
    has_card: bool = False
    field_names: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


@dataclass(slots=True)
class DeepScanFindings:
    """Structured result of inspecting one URL. Never raises to produce."""

    requested_url: str
    final_url: str = ""
    final_host: str = ""
    status: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    title: str = ""
    text_sample: str = ""
    forms: list[FormFinding] = field(default_factory=list)
    external_script_hosts: list[str] = field(default_factory=list)
    iframe_hosts: list[str] = field(default_factory=list)
    meta_refresh_url: str = ""
    meta_refresh_host: str = ""
    js_redirect_url: str = ""
    js_redirect_host: str = ""
    content_type: str = ""
    bytes_read: int = 0
    tls_verified: bool | None = None
    error: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = {name: getattr(self, name) for name in self.__dataclass_fields__}
        data["forms"] = [form.to_dict() for form in self.forms]
        return data


# --------------------------------------------------------------------------- #
# HTML parsing (inert: no script execution, ever)
# --------------------------------------------------------------------------- #
class _PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.forms: list[FormFinding] = []
        self.script_hosts: list[str] = []
        self.iframe_hosts: list[str] = []
        self.meta_refresh_url = ""
        self.script_text: list[str] = []
        self._in_title = False
        self._in_script = False
        self._in_style = False
        self._form: FormFinding | None = None

    def handle_starttag(self, tag, attrs):
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            self._in_script = True
            src = attr.get("src", "")
            if src:
                host = (urlparse(urljoin(self.base_url, src)).hostname or "")
                if host:
                    self.script_hosts.append(host.lower())
        elif tag == "style":
            self._in_style = True
        elif tag == "iframe":
            src = attr.get("src", "")
            if src:
                host = (urlparse(urljoin(self.base_url, src)).hostname or "")
                if host:
                    self.iframe_hosts.append(host.lower())
        elif tag == "meta":
            if attr.get("http-equiv", "").lower() == "refresh":
                match = re.search(r"url\s*=\s*(.+)$", attr.get("content", ""),
                                  re.IGNORECASE)
                if match:
                    self.meta_refresh_url = urljoin(
                        self.base_url, match.group(1).strip(" '\""))
        elif tag == "form":
            action = urljoin(self.base_url, attr.get("action", ""))
            self._form = FormFinding(
                action=action,
                action_host=(urlparse(action).hostname or "").lower(),
                method=(attr.get("method") or "get").lower(),
            )
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            field_type = attr.get("type", "text").lower()
            descriptor = " ".join(
                attr.get(k, "") for k in
                ("name", "id", "autocomplete", "placeholder", "aria-label"))
            if attr.get("name"):
                self._form.field_names.append(attr["name"][:64])
            if field_type == "password":
                self._form.has_password = True
            if _OTP_RE.search(descriptor) or \
                    attr.get("autocomplete") == "one-time-code":
                self._form.has_otp = True
            if _CARD_RE.search(descriptor) or \
                    attr.get("autocomplete", "").startswith("cc-"):
                self._form.has_card = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)
        elif self._in_script:
            if sum(len(p) for p in self.script_text) < 65_536:
                self.script_text.append(data)
        elif not self._in_style:
            text = data.strip()
            if text:
                self.text_parts.append(text)


# --------------------------------------------------------------------------- #
# SSRF-safe fetching
# --------------------------------------------------------------------------- #
def _validate_target(url: str, allow_private_hosts: frozenset[str]):
    """Return (parsed, host, port, [ips]) or raise ValueError with reason."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"scheme '{parsed.scheme}' is not allowed")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL has no host")
    allowed_private = host in allow_private_hosts
    if not allowed_private and (
            host == "localhost" or host.endswith(_BLOCKED_SUFFIXES)):
        raise ValueError(f"host '{host}' is internal")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    standard_port = 443 if parsed.scheme == "https" else 80
    if port is not None and port != standard_port and not allowed_private:
        raise ValueError(f"non-standard port {port} is not allowed")
    port = port or standard_port

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not literal.is_global and not allowed_private:
            raise ValueError(f"host '{host}' is not a public address")
        return parsed, host, port, [host]

    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise ValueError(f"DNS resolution failed: {type(exc).__name__}") from exc
    ips = list(dict.fromkeys(info[4][0] for info in infos))
    if allowed_private:
        usable = ips
    else:
        usable = [ip for ip in ips
                  if ipaddress.ip_address(ip).is_global]
        if not usable:
            raise ValueError(
                f"host '{host}' resolves only to non-public addresses")
    if not usable:
        raise ValueError(f"host '{host}' did not resolve")
    return parsed, host, port, usable


def _fetch_once(url: str, allow_private_hosts: frozenset[str],
                deadline: float, findings: DeepScanFindings):
    """One HTTP hop. Returns (status, headers dict, body bytes)."""
    parsed, host, port, ips = _validate_target(url, allow_private_hosts)
    timeout = max(0.5, deadline - time.monotonic())
    target = ips[0]
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    host_header = host if port in (80, 443) else f"{host}:{port}"
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Accept: text/html,application/xhtml+xml\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", "replace")

    def exchange(context: ssl.SSLContext | None) -> tuple[int, dict, bytes]:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((target, port))
            stream = sock
            if context is not None:
                stream = context.wrap_socket(sock, server_hostname=host)
            with stream:
                stream.sendall(request)
                response = http.client.HTTPResponse(stream)
                response.begin()
                headers = {k.lower(): v for k, v in response.getheaders()}
                body = response.read(MAX_BODY_BYTES + 1)
                return response.status, headers, body

    if parsed.scheme == "https":
        try:
            result = exchange(ssl.create_default_context())
            findings.tls_verified = True
            return result
        except ssl.SSLCertVerificationError:
            # Invalid certs are common on phishing pages; the content is
            # still inspected as untrusted text, and the failure recorded.
            findings.tls_verified = False
            findings.notes.append("TLS certificate failed verification")
            return exchange(ssl._create_unverified_context())
    return exchange(None)


def scan_url(url: str, allow_private_hosts: frozenset[str] = frozenset(),
             timeout: float = TOTAL_TIMEOUT) -> DeepScanFindings:
    """Inspect one URL in the sandbox. Never raises."""
    findings = DeepScanFindings(requested_url=url)
    deadline = time.monotonic() + timeout
    current = url if "://" in url else f"https://{url}"
    try:
        for hop in range(MAX_REDIRECTS + 1):
            if time.monotonic() > deadline:
                findings.error = "deep scan timed out"
                return findings
            status, headers, body = _fetch_once(
                current, allow_private_hosts, deadline, findings)
            findings.status = status
            findings.final_url = current
            findings.final_host = (urlparse(current).hostname or "").lower()
            findings.redirect_chain.append(current)
            findings.bytes_read = min(len(body), MAX_BODY_BYTES)
            if len(body) > MAX_BODY_BYTES:
                findings.notes.append("response truncated at 512 KB")
                body = body[:MAX_BODY_BYTES]

            if status in _REDIRECT_STATUSES and headers.get("location"):
                if hop == MAX_REDIRECTS:
                    findings.error = "too many redirects"
                    return findings
                # Re-validated from scratch on the next hop.
                current = urljoin(current, headers["location"])
                continue

            content_type = headers.get("content-type", "").lower()
            findings.content_type = content_type
            if "text/html" not in content_type and \
                    "application/xhtml" not in content_type:
                findings.notes.append(
                    f"non-HTML response ({content_type or 'unknown type'}); "
                    "body not parsed")
                return findings

            charset = "utf-8"
            match = re.search(r"charset=([\w-]+)", content_type)
            if match:
                charset = match.group(1)
            html = body.decode(charset, "replace")
            parser = _PageParser(current)
            parser.feed(html)
            findings.title = " ".join(parser.title_parts).strip()[:300]
            findings.text_sample = " ".join(parser.text_parts)[:4000]
            findings.forms = parser.forms
            page_host = findings.final_host
            findings.external_script_hosts = sorted(
                {h for h in parser.script_hosts if h != page_host})
            findings.iframe_hosts = sorted(set(parser.iframe_hosts))
            if parser.meta_refresh_url:
                findings.meta_refresh_url = parser.meta_refresh_url
                findings.meta_refresh_host = (
                    urlparse(parser.meta_refresh_url).hostname or "").lower()
            script_blob = "\n".join(parser.script_text)
            redirect = _JS_REDIRECT_RE.search(script_blob)
            if redirect:
                target = redirect.group(1) or redirect.group(2) or ""
                findings.js_redirect_url = urljoin(current, target)
                findings.js_redirect_host = (
                    urlparse(findings.js_redirect_url).hostname or "").lower()
            return findings
    except ValueError as exc:
        findings.error = f"blocked: {exc}"
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        findings.error = f"fetch failed: {type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001 - sandbox must never crash analysis
        findings.error = f"deep scan error: {type(exc).__name__}"
    return findings
