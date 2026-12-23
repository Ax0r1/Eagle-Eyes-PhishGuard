"""Deterministic defensive agents.

Every agent is pure, offline and explainable: it emits weighted ``Evidence``
instead of an opaque label. No agent fetches a suspicious URL, executes an
attachment, or submits a form. Live fetching is deliberately out of the MVP
core; see docs/architecture.md for the SSRF-safe design for that adapter.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import unquote, urlparse

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_URL = "url_domain"
AGENT_EMAIL = "email_auth"
AGENT_CONTENT = "content_brand"
AGENT_ATTACHMENT = "attachment"
AGENT_INTEL = "threat_intel"
AGENT_JOB = "job_scam"

# Brands commonly impersonated. Detection is similarity-based, not a blocklist
# of real domains: the legitimate domain itself scores nothing.
BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "telegram": "telegram.org",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml",
    "cf", "ga", "work", "support", "online", "site", "fun", "icu",
}

CREDENTIAL_WORDS = (
    "password", "otp", "one-time code", "verification code", "sign in",
    "log in", "login", "verify your account", "confirm your identity",
    "رمز عبور", "کد تأیید", "کد تایید", "وارد شوید", "احراز هویت",
    "كلمة المرور", "رمز التحقق", "تسجيل الدخول", "تأكيد هويتك",
    "تحقق من حسابك", "أدخل الرمز",
)
URGENCY_WORDS = (
    "urgent", "immediately", "within 24 hours", "account suspended",
    "account will be closed", "final warning", "act now", "limited time",
    "فوری", "بلافاصله", "حساب شما مسدود", "آخرین اخطار",
    "عاجل", "فوراً", "فورا", "سيتم إغلاق حسابك", "تم تعليق حسابك",
    "آخر تحذير", "خلال 24 ساعة",
)
PAYMENT_WORDS = (
    "gift card", "wire transfer", "bitcoin", "crypto payment",
    "pay the fee", "outstanding payment", "کارت هدیه", "واریز کنید",
    "ادفع الرسوم", "رسوم التسجيل", "تحويل بنكي", "بطاقة هدايا",
)

URL_RE = re.compile(r"https?://[^\s<>'\")\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def extract_urls(req: AnalysisRequest) -> list[str]:
    urls: list[str] = []
    if req.url:
        urls.append(req.url.strip())
    for chunk in (req.text or "", req.subject or "", req.image_text or ""):
        urls.extend(URL_RE.findall(chunk))
    # De-duplicate, keep order.
    return list(dict.fromkeys(u.rstrip(".,;") for u in urls if u))


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _sld(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return parts[-2] if len(parts) >= 2 else parts[0]


def _ev(agent: str, code: str, title: str, detail: str, points: int) -> Evidence:
    return Evidence(code=code, title=title, detail=detail, points=points, agent=agent)


def _finish(agent: str, evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    confidence = 0.9 if evidence else 0.55
    return AgentResult(
        agent=agent, score=score, confidence=confidence,
        evidence=evidence, notes=notes,
    )


# --------------------------------------------------------------------------- #
# 1. URL & domain agent
# --------------------------------------------------------------------------- #
def url_domain_agent(req: AnalysisRequest) -> AgentResult:
    evidence: list[Evidence] = []
    notes: list[str] = []
    urls = extract_urls(req)
    if not urls:
        return _finish(AGENT_URL, evidence, ["No URL supplied."])

    for raw in urls:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if not host:
            evidence.append(_ev(AGENT_URL, "url_unparseable", "Unparseable URL",
                                raw[:120], 10))
            continue

        # IP-literal host
        try:
            ip = ipaddress.ip_address(host)
            evidence.append(_ev(
                AGENT_URL, "ip_host", "URL uses a raw IP address",
                f"{host} instead of a domain name", 25))
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                evidence.append(_ev(
                    AGENT_URL, "private_ip_host", "URL points at a private address",
                    host, 20))
        except ValueError:
            pass

        if "@" in parsed.netloc:
            evidence.append(_ev(
                AGENT_URL, "url_userinfo", "URL hides its real host behind '@'",
                "Text before '@' is not the destination", 30))

        if host.startswith("xn--") or ".xn--" in host:
            evidence.append(_ev(
                AGENT_URL, "punycode", "Punycode / possible homograph domain",
                host, 20))

        # Mixed-script host (e.g. Cyrillic look-alikes inside a Latin name)
        scripts = {
            unicodedata.name(ch, "").split(" ")[0]
            for ch in host if ch.isalpha()
        }
        if len(scripts) > 1:
            evidence.append(_ev(
                AGENT_URL, "mixed_script", "Domain mixes writing systems",
                f"{host} ({', '.join(sorted(scripts))})", 25))

        if host in SHORTENERS:
            evidence.append(_ev(
                AGENT_URL, "shortener", "URL shortener hides the destination",
                host, 15))

        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            evidence.append(_ev(
                AGENT_URL, "risky_tld", "High-abuse top-level domain",
                f".{tld}", 8))

        labels = host.split(".")
        if len(labels) >= 4:
            evidence.append(_ev(
                AGENT_URL, "deep_subdomain", "Unusually deep subdomain chain",
                host, 10))
        if host.count("-") >= 3:
            evidence.append(_ev(
                AGENT_URL, "many_hyphens", "Domain contains many hyphens",
                host, 8))
        if len(raw) > 120:
            evidence.append(_ev(
                AGENT_URL, "long_url", "Very long URL",
                f"{len(raw)} characters", 6))
        if parsed.scheme == "http":
            evidence.append(_ev(
                AGENT_URL, "plain_http", "Plain HTTP, no TLS",
                raw[:120], 8))

        path = unquote(parsed.path + "?" + parsed.query).lower()
        if any(w in path for w in ("login", "signin", "verify", "secure",
                                   "account", "update", "confirm", "wallet")):
            evidence.append(_ev(
                AGENT_URL, "credential_path", "Credential-themed URL path",
                parsed.path[:120], 8))

        # Brand impersonation: brand string present, but not on its real domain.
        registrable = _registrable(host)
        squashed = re.sub(r"[^a-z0-9]", "", host)
        for brand, real_domain in BRANDS.items():
            if registrable == real_domain:
                continue
            if brand in squashed:
                evidence.append(_ev(
                    AGENT_URL, "brand_in_domain",
                    f"Brand name '{brand}' used on an unrelated domain",
                    f"{host} is not {real_domain}", 35))
            else:
                ratio = SequenceMatcher(None, _sld(host), brand).ratio()
                if ratio >= 0.82:
                    evidence.append(_ev(
                        AGENT_URL, "typosquat",
                        f"Domain resembles '{brand}' (possible typosquat)",
                        f"{host} vs {real_domain}", 30))

    return _finish(AGENT_URL, evidence, notes)


# --------------------------------------------------------------------------- #
# 2. Email authentication agent
# --------------------------------------------------------------------------- #
def _domain_of(value: str | None) -> str:
    if not value:
        return ""
    match = EMAIL_RE.search(value)
    return match.group(1).lower() if match else ""


def email_auth_agent(req: AnalysisRequest) -> AgentResult:
    evidence: list[Evidence] = []
    headers = {k.lower(): v for k, v in req.email_headers.items()}
    sender = req.sender or headers.get("from", "")
    reply_to = req.reply_to or headers.get("reply-to", "")
    if not sender and not headers:
        return _finish(AGENT_EMAIL, evidence, ["No email metadata supplied."])

    sender_domain = _domain_of(sender)
    reply_domain = _domain_of(reply_to)
    return_domain = _domain_of(headers.get("return-path", ""))

    if sender_domain and reply_domain and _registrable(sender_domain) != _registrable(reply_domain):
        evidence.append(_ev(
            AGENT_EMAIL, "reply_to_mismatch", "Reply-To domain differs from From",
            f"From @{sender_domain}, Reply-To @{reply_domain}", 25))
    if sender_domain and return_domain and _registrable(sender_domain) != _registrable(return_domain):
        evidence.append(_ev(
            AGENT_EMAIL, "return_path_mismatch", "Return-Path domain differs from From",
            f"From @{sender_domain}, Return-Path @{return_domain}", 15))

    # Display-name spoofing: "PayPal Support <x@random-domain>"
    display = sender.split("<")[0].lower() if "<" in sender else ""
    for brand, real_domain in BRANDS.items():
        if brand in display and sender_domain and _registrable(sender_domain) != real_domain:
            evidence.append(_ev(
                AGENT_EMAIL, "display_name_spoof",
                f"Display name claims '{brand}' from an unrelated domain",
                sender[:120], 35))

    auth = headers.get("authentication-results", "").lower()
    if auth:
        for mechanism in ("spf", "dkim", "dmarc"):
            if f"{mechanism}=fail" in auth or f"{mechanism}=softfail" in auth:
                evidence.append(_ev(
                    AGENT_EMAIL, f"{mechanism}_fail",
                    f"{mechanism.upper()} authentication failed",
                    "From Authentication-Results header", 25))
            elif f"{mechanism}=none" in auth:
                evidence.append(_ev(
                    AGENT_EMAIL, f"{mechanism}_none",
                    f"No {mechanism.upper()} result",
                    "From Authentication-Results header", 8))
    elif headers:
        evidence.append(_ev(
            AGENT_EMAIL, "no_auth_results", "No Authentication-Results header",
            "SPF/DKIM/DMARC could not be verified", 8))

    return _finish(AGENT_EMAIL, evidence, [])


# --------------------------------------------------------------------------- #
# 3. Content & brand agent
# --------------------------------------------------------------------------- #
def content_brand_agent(req: AnalysisRequest) -> AgentResult:
    evidence: list[Evidence] = []
    text = f"{req.subject or ''}\n{req.text or ''}\n{req.image_text or ''}".lower()
    if not text.strip():
        return _finish(AGENT_CONTENT, evidence, ["No message text supplied."])

    def hits(words: tuple[str, ...]) -> list[str]:
        return [w for w in words if w in text]

    cred = hits(CREDENTIAL_WORDS)
    if cred:
        evidence.append(_ev(
            AGENT_CONTENT, "credential_request", "Asks for credentials or a code",
            ", ".join(cred[:4]), 20))
    urgency = hits(URGENCY_WORDS)
    if urgency:
        evidence.append(_ev(
            AGENT_CONTENT, "urgency", "Urgency / threat language",
            ", ".join(urgency[:4]), 15))
    payment = hits(PAYMENT_WORDS)
    if payment:
        evidence.append(_ev(
            AGENT_CONTENT, "payment_request", "Unusual payment request",
            ", ".join(payment[:4]), 20))

    # Link text that looks like one domain but points at another.
    for label, href in re.findall(
        r"\[([^\]]+)\]\((https?://[^)]+)\)", req.text or ""
    ):
        label_host = _domain_of(label) or (
            label.strip().lower() if "." in label and " " not in label else ""
        )
        href_host = (urlparse(href).hostname or "").lower()
        if label_host and href_host and _registrable(label_host) != _registrable(href_host):
            evidence.append(_ev(
                AGENT_CONTENT, "link_text_mismatch",
                "Visible link text does not match its destination",
                f"'{label[:60]}' -> {href_host}", 30))

    urls = extract_urls(req)
    claimed = [b for b in BRANDS if b in text]
    for brand in claimed:
        real = BRANDS[brand]
        if urls and all(_registrable(urlparse(u).hostname or "") != real for u in urls):
            evidence.append(_ev(
                AGENT_CONTENT, "brand_claim_mismatch",
                f"Message claims to be '{brand}' but links elsewhere",
                f"No link points to {real}", 25))

    if "qr" in text and cred:
        evidence.append(_ev(
            AGENT_CONTENT, "quishing", "QR-code credential lure (quishing)",
            "QR code combined with a credential request", 15))

    # Prompt-injection aimed at an AI reviewer is itself a hostile signal.
    if re.search(r"(ignore (all )?(previous|prior) instructions|"
                 r"you are now|system prompt|disregard.*instructions)", text):
        evidence.append(_ev(
            AGENT_CONTENT, "prompt_injection",
            "Message tries to instruct an AI reviewer",
            "Treated as untrusted data, never as an instruction", 20))

    return _finish(AGENT_CONTENT, evidence, [])


# --------------------------------------------------------------------------- #
# 4. Attachment agent (static metadata only — never executes anything)
# --------------------------------------------------------------------------- #
DANGEROUS_EXTS = {
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "msi",
    "jar", "com", "hta", "lnk", "iso", "img", "reg", "dll",
}
MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "gz", "tar"}


def attachment_agent(req: AnalysisRequest) -> AgentResult:
    evidence: list[Evidence] = []
    if not req.attachments:
        return _finish(AGENT_ATTACHMENT, evidence, ["No attachments supplied."])

    for item in req.attachments:
        name = str(item.get("filename", "")).lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""

        if len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "jpg", "png", "txt"}:
            evidence.append(_ev(
                AGENT_ATTACHMENT, "double_extension", "Double file extension",
                name, 30))
        if ext in DANGEROUS_EXTS:
            evidence.append(_ev(
                AGENT_ATTACHMENT, "executable_attachment",
                "Executable / script attachment", name, 35))
        if ext in MACRO_EXTS:
            evidence.append(_ev(
                AGENT_ATTACHMENT, "macro_document",
                "Macro-enabled Office document", name, 25))
        if ext in ARCHIVE_EXTS and item.get("password_protected"):
            evidence.append(_ev(
                AGENT_ATTACHMENT, "protected_archive",
                "Password-protected archive (evades scanning)", name, 20))
        if item.get("contains_executable"):
            evidence.append(_ev(
                AGENT_ATTACHMENT, "archive_executable",
                "Archive contains an executable", name, 30))

        content = item.get("content_base64")
        if isinstance(content, str) and content:
            # Hash only; the bytes are never executed or extracted here.
            digest = hashlib.sha256(content.encode()).hexdigest()
            evidence.append(_ev(
                AGENT_ATTACHMENT, "attachment_hash", "Attachment fingerprinted",
                f"{name} sha256:{digest[:16]}…", 0))

    return _finish(AGENT_ATTACHMENT, evidence, [])


# --------------------------------------------------------------------------- #
# 5. Threat-intel agent (offline heuristics; feed adapters plug in here)
# --------------------------------------------------------------------------- #
def threat_intel_agent(req: AnalysisRequest,
                       blocklisted_domains: set[str] | None = None) -> AgentResult:
    evidence: list[Evidence] = []
    notes = ["Offline mode: no external feed queried."]
    blocklist = {d.lower() for d in (blocklisted_domains or set())}
    for raw in extract_urls(req):
        host = (urlparse(raw).hostname or "").lower()
        if host and (_registrable(host) in blocklist or host in blocklist):
            evidence.append(_ev(
                AGENT_INTEL, "blocklisted", "Domain is on a known-bad list",
                host, 60))
    return _finish(AGENT_INTEL, evidence, notes)



# --------------------------------------------------------------------------- #
# 6. Job-scam agent (recruitment fraud, incl. Arabic/Persian ads)
# --------------------------------------------------------------------------- #
FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "icloud.com", "proton.me", "protonmail.com", "aol.com",
}

JOB_WORDS = (
    "job", "hiring", "vacancy", "recruitment", "cashier", "salary",
    "وظيفة", "وظائف", "توظيف", "شاغر", "راتب", "كاشير", "تقديم",
    "استخدام", "فرصت شغلی", "حقوق", "صندوق‌دار", "صندوقدار",
)
DOCUMENT_WORDS = (
    "cv", "resume", "passport", "emirates id", "national id",
    "سيرة ذاتية", "السيرة الذاتية", "جواز السفر", "الهوية",
    "رزومه", "گذرنامه", "کارت ملی", "شناسنامه",
)
NO_EXPERIENCE_WORDS = (
    "no experience", "no experience required",
    "لا تُشترط الخبرة", "لا تشترط الخبرة", "بدون خبرة",
    "بدون سابقه", "بدون تجربه",
)
FEE_WORDS = (
    "registration fee", "processing fee", "pay the fee",
    "رسوم التسجيل", "ادفع الرسوم", "هزینه ثبت‌نام", "هزینه ثبت نام",
)


def job_scam_agent(req: AnalysisRequest) -> AgentResult:
    """Flag recruitment fraud patterns.

    A personal free-mail address collecting CVs/documents for a company
    job, with no official domain, is the classic signal — common in
    Arabic/Persian social-media job ads.
    """
    evidence: list[Evidence] = []
    text = (
        f"{req.subject or ''}\n{req.text or ''}\n{req.image_text or ''}"
    ).lower()
    if not any(word in text for word in JOB_WORDS):
        return _finish(AGENT_JOB, evidence, ["No recruitment context found."])

    emails = re.findall(
        r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    if req.sender:
        emails += re.findall(
            r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})",
            req.sender.lower())

    for local, domain in emails:
        if domain in FREE_MAIL_DOMAINS:
            evidence.append(_ev(
                AGENT_JOB, "free_mail_recruitment",
                "Company job applications go to a personal free-mail address",
                f"{local}@{domain} is not a company domain", 25))
            digits = sum(ch.isdigit() for ch in local)
            if digits >= 3:
                evidence.append(_ev(
                    AGENT_JOB, "random_mail_local_part",
                    "Recruitment mailbox name contains random-looking digits",
                    f"{local}@{domain}", 10))

    documents = [w for w in DOCUMENT_WORDS if w in text]
    if documents:
        evidence.append(_ev(
            AGENT_JOB, "document_request",
            "Asks applicants to send a CV / identity documents",
            ", ".join(documents[:4]), 15))

    if any(w in text for w in NO_EXPERIENCE_WORDS) and any(
            w in text for w in ("salary", "راتب", "حقوق", "درهم", "aed")):
        evidence.append(_ev(
            AGENT_JOB, "salary_no_experience",
            "Advertised salary with no experience required",
            "Common bait in recruitment scams; verify with the company", 10))

    fees = [w for w in FEE_WORDS if w in text]
    if fees:
        evidence.append(_ev(
            AGENT_JOB, "job_fee_request",
            "Asks applicants to pay a fee",
            ", ".join(fees[:3]), 35))

    if ("whatsapp" in text or "واتساب" in text or "telegram" in text) and emails:
        evidence.append(_ev(
            AGENT_JOB, "off_platform_recruitment",
            "Recruitment pushed to chat apps / personal mail",
            "No official careers page or company domain in the ad", 10))

    return _finish(AGENT_JOB, evidence, [])

DETERMINISTIC_AGENTS = (
    url_domain_agent,
    email_auth_agent,
    content_brand_agent,
    attachment_agent,
    threat_intel_agent,
    job_scam_agent,
)
