"""Identity / account-abuse intelligence agent (v4).

Extends the email-auth agent's display-name check with: lookalike sender
domains (edit distance + leet/homoglyph normalisation against protected
brand domains), free-mail senders claiming executive/brand identity,
Reply-To divergence onto free-mail or lookalike domains, and
session-theft / MFA-fatigue lures in the body (session-token and cookie
asks, push-approval pressure) in English and Arabic.

Brand data is imported lazily from ``app.agents`` so this module can be
registered by the orchestrator without an import cycle. Awareness
phrasing ("we will never ask…", "do not share…") suppresses the
secret-ask signals so legitimate security notices stay benign.
"""

from __future__ import annotations

import re

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_IDENTITY = "identity_intel"

FREE_MAIL = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "icloud.com", "aol.com", "protonmail.com", "proton.me", "gmx.com",
    "mail.com", "yandex.com", "zoho.com",
}
_EXEC_WORDS = re.compile(
    r"\b(ceo|cfo|coo|chairman|chief executive|managing director|"
    r"المدير التنفيذي|رئيس مجلس الإدارة|المدير العام)\b", re.IGNORECASE)
_MULTI_SUFFIXES = {"gov.ae", "ac.ae", "sch.ae", "org.ae", "mil.ae",
                   "net.ae", "co.ae", "co.uk", "org.uk", "com.au",
                   "com.br", "co.in", "com.sa", "com.eg"}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})

_SESSION_ASKS = (
    "session token", "session cookie", "auth token", "access token",
    "cookie value", "send your cookie", "share your session",
    "رمز الجلسة", "ملف تعريف الارتباط", "رمز المصادقة",
    "أرسل رمز الجلسة", "شارك رمز الجلسة",
)
_MFA_FATIGUE = (
    "approve the push", "approve the sign-in request",
    "approve the login request", "keep approving", "approve it again",
    "tap approve", "press approve", "approve the notification",
    "وافق على طلب تسجيل الدخول", "اضغط موافق", "وافق على الإشعار",
    "استمر في الموافقة",
)
_AWARENESS = (
    "never ask", "will never ask", "do not share", "don't share",
    "never share", "we never request", "لن نطلب", "لا تشارك",
    "لا ترسل رمز", "if you did not initiate", "if you didn't initiate",
    "if this was not you", "إذا لم تكن أنت",
)


def _finish(evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return AgentResult(agent=AGENT_IDENTITY, score=score,
                       confidence=0.9 if evidence else 0.55,
                       evidence=evidence, notes=notes)


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _domain_of(address: str) -> str:
    match = re.search(r"[\w.+-]+@([\w.-]+)", address or "")
    return match.group(1).lower().strip(".") if match else ""


def _sld(domain: str) -> str:
    return _registrable(domain).split(".")[0]


def levenshtein(a: str, b: str, cap: int = 3) -> int:
    """Bounded edit distance; returns cap+1 once clearly beyond cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        if min(current) > cap:
            return cap + 1
        previous = current
    return previous[-1]


def _normalise_label(label: str) -> str:
    squashed = re.sub(r"[^a-z0-9]", "", label.lower())
    return squashed.translate(_LEET).replace("rn", "m").replace("vv", "w")


def lookalike_brand(domain: str) -> tuple[str, str, int] | None:
    """(brand, real_domain, distance) if sender domain imitates a brand.

    Exact brand domains and their subdomains are legitimate and return
    None. Distance 0 after leet/homoglyph normalisation (e.g.
    ``emiratesnbd`` spelled with a zero, or ``rnashreq``) is the
    strongest impersonation shape.
    """
    from .agents import BRANDS  # lazy: avoids import cycle at registration

    registrable = _registrable(domain)
    label = _normalise_label(_sld(domain))
    if not label:
        return None
    best: tuple[str, str, int] | None = None
    for brand, real_domains in BRANDS.items():
        if registrable in real_domains:
            return None
        for real in real_domains:
            real_label = _normalise_label(_sld(real))
            if len(real_label) < 4:
                continue
            distance = levenshtein(label, real_label, cap=2)
            if distance <= 2 and (best is None or distance < best[2]):
                best = (brand, real, distance)
    return best


def identity_agent(req: AnalysisRequest) -> AgentResult:
    headers = {k.lower(): v for k, v in req.email_headers.items()}
    sender = req.sender or headers.get("from", "")
    reply_to = req.reply_to or headers.get("reply-to", "")
    text = "\n".join(p for p in (req.subject, req.text, req.image_text)
                     if p)
    if not sender and not text.strip():
        return _finish([], ["No sender or message text supplied."])

    evidence: list[Evidence] = []
    notes: list[str] = []
    fired: set[str] = set()

    def add(code: str, title: str, detail: str, points: int) -> None:
        if code in fired:
            return
        fired.add(code)
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points, agent=AGENT_IDENTITY))

    sender_domain = _domain_of(sender)
    reply_domain = _domain_of(reply_to)
    display = sender.split("<")[0].strip().strip('"') if sender else ""

    # Lookalike sender domain vs protected brands.
    if sender_domain:
        hit = lookalike_brand(sender_domain)
        if hit:
            brand, real, distance = hit
            points = 55 if distance == 0 else 45 if distance == 1 else 30
            add("lookalike_sender_domain",
                f"Sender domain imitates '{brand}'",
                f"@{sender_domain} vs real @{real} "
                f"(normalised edit distance {distance})", points)

    # Free-mail sender claiming executive or brand identity.
    if sender_domain and _registrable(sender_domain) in FREE_MAIL:
        if _EXEC_WORDS.search(display):
            add("freemail_executive_claim",
                "Executive identity claimed from free-mail account",
                f"{sender[:100]} — executives do not direct payments "
                "from personal free-mail", 45)
        else:
            from .agents import _claimed_brands
            claimed = _claimed_brands(display)
            if claimed:
                add("freemail_brand_claim",
                    f"Brand identity '{claimed[0]}' claimed from free-mail",
                    sender[:100], 45)

    # Display name is itself an email address on another domain
    # ("ceo@company.com" <attacker@evil.example>).
    display_addr_domain = _domain_of(display)
    if display_addr_domain and sender_domain and \
            _registrable(display_addr_domain) != _registrable(sender_domain):
        add("display_address_spoof",
            "Display name is an address on a different domain",
            f"Display {display[:80]!r} vs actual @{sender_domain}", 40)

    # Reply-To divergence onto free-mail / lookalike (extends email_auth's
    # plain mismatch with where the replies actually land).
    if sender_domain and reply_domain and \
            _registrable(sender_domain) != _registrable(reply_domain):
        if _registrable(reply_domain) in FREE_MAIL:
            add("reply_to_freemail",
                "Replies diverted to a free-mail account",
                f"From @{sender_domain}, Reply-To @{reply_domain}", 40)
        else:
            hit = lookalike_brand(reply_domain)
            if hit:
                add("reply_to_lookalike",
                    f"Reply-To domain imitates '{hit[0]}'",
                    f"Reply-To @{reply_domain} vs real @{hit[1]}", 45)

    # Session-theft and MFA-fatigue lures in the body.
    lowered = text.lower()
    awareness = any(p in lowered for p in _AWARENESS)
    if not awareness:
        for phrase in _SESSION_ASKS:
            if phrase in lowered:
                add("session_token_request",
                    "Asks for session token / cookie (session theft)",
                    f"Matched: {phrase!r}; session artefacts bypass "
                    "password + MFA entirely", 50)
                break
        for phrase in _MFA_FATIGUE:
            if phrase in lowered:
                add("mfa_fatigue_push",
                    "MFA push-approval pressure (fatigue attack)",
                    f"Matched: {phrase!r}", 45)
                break
    elif any(p in lowered for p in _SESSION_ASKS + _MFA_FATIGUE):
        notes.append("Token/MFA wording present in an awareness framing "
                     "('never ask' / 'do not share'); not scored.")

    if not evidence and not notes:
        notes.append("No identity-abuse patterns matched.")
    return _finish(evidence, notes)
