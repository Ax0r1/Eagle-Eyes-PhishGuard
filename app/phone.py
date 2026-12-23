"""Phone-number and QR-payload agents (v3).

Defensive, offline, explainable. The phone agent never dials or looks up a
number: it checks the *shape* of the number against official UAE helplines,
UAE numbering patterns and known premium-rate / impersonation patterns.
The QR agent scores the decoded payload channel (quishing); the payload
itself is merged into the URL/text pipeline by the orchestrator so brand
impersonation inside a QR code is scored by the same agents as a link.
"""

from __future__ import annotations

import re

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_PHONE = "phone"
AGENT_QR = "qr_payload"

# Well-known official UAE numbers (verified public helplines).
OFFICIAL_UAE = {
    "999": "UAE Police emergency",
    "998": "UAE Ambulance emergency",
    "997": "UAE Civil Defence (fire) emergency",
    "901": "Dubai Police non-emergency",
    "8001700": "RAKTA (Ras Al Khaimah Transport Authority) call centre",
    "8002626": "Abu Dhabi Police Aman service",
}

UAE_MOBILE_PREFIXES = {"050", "052", "054", "055", "056", "058"}
UAE_LANDLINE_AREAS = {"02", "03", "04", "06", "07", "09"}

# Premium-rate / high-cost prefixes commonly abused in callback scams.
PREMIUM_PREFIXES = (
    "0900", "0901", "0906", "1900", "1976", "44070", "4470", "4490",
    "00881", "00882", "00883", "882", "881", "979", "252", "371", "375",
)


def _finish(agent: str, evidence: list[Evidence],
            notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return AgentResult(agent=agent, score=score,
                       confidence=0.9 if evidence else 0.55,
                       evidence=evidence, notes=notes)


def normalise_phone(raw: str) -> tuple[str, bool]:
    """Return (digits, had_plus). Strips spaces, dashes, brackets, dots."""
    text = (raw or "").strip()
    had_plus = text.startswith("+") or text.startswith("00")
    digits = re.sub(r"\D", "", text)
    if text.startswith("00"):
        digits = digits[2:]
    return digits, had_plus


def _local_uae(digits: str, had_plus: bool) -> str | None:
    """Convert +971 / 971 forms to local 0-prefixed form when plausible."""
    if digits.startswith("971") and len(digits) >= 11:
        return "0" + digits[3:]
    if digits.startswith("0"):
        return digits
    return None


def phone_agent(req: AnalysisRequest) -> AgentResult:
    raw = (req.phone_number or "").strip()
    if not raw:
        return _finish(AGENT_PHONE, [], ["No phone number supplied."])
    digits, had_plus = normalise_phone(raw)
    evidence: list[Evidence] = []
    notes: list[str] = []

    def add(code: str, title: str, detail: str, points: int) -> None:
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points, agent=AGENT_PHONE))

    # Official helpline, in local or +971 form.
    local = _local_uae(digits, had_plus)
    intl_rest = digits[3:] if digits.startswith("971") else None
    official_key = digits if digits in OFFICIAL_UAE else (
        local if local in OFFICIAL_UAE else (
            intl_rest if intl_rest in OFFICIAL_UAE else None))
    if official_key:
        notes.append(f"Official UAE helpline: {OFFICIAL_UAE[official_key]} "
                     f"({official_key}).")
        return _finish(AGENT_PHONE, [], notes)

    # Lookalike of an official number: official digits padded/extended.
    for official, name in OFFICIAL_UAE.items():
        if len(digits) > len(official) and (
                digits.startswith(official) or digits.endswith(official)):
            add("official_number_lookalike",
                "Number imitates an official UAE helpline",
                f"{digits} embeds {official} ({name}) but is not that number",
                50)
            break

    # Premium-rate / satellite callback patterns.
    intl = digits if had_plus else digits
    if any(intl.startswith(p) for p in PREMIUM_PREFIXES):
        add("premium_rate_number",
            "Premium-rate / high-cost callback pattern",
            f"{raw} matches a premium-rate prefix; missed-call callback "
            "scams bill the victim per minute",
            45)

    # Length sanity (E.164 allows at most 15 digits).
    if len(digits) < 7:
        if 3 <= len(digits) <= 5:
            add("unknown_short_code",
                "Unknown short code (not an official UAE helpline)",
                f"{digits} is a short code but not 999/998/997/901",
                20)
        else:
            add("invalid_phone_length",
                "Number too short to be a real subscriber number",
                f"{len(digits)} digits", 35)
    elif len(digits) > 15:
        add("invalid_phone_length",
            "Number longer than the E.164 maximum (15 digits)",
            f"{len(digits)} digits", 35)

    # Repeated / sequential digit padding.
    if re.search(r"(\d)\1{5,}", digits) or "1234567" in digits \
            or "7654321" in digits:
        add("repeated_digit_padding",
            "Repeated or sequential digit padding",
            "Generated-looking numbers are used to evade blocklists", 20)

    # UAE numbering plan checks.
    if local and local.startswith("05") and len(local) == 10:
        if local[:3] in UAE_MOBILE_PREFIXES:
            notes.append(f"Valid UAE mobile format ({local[:3]} prefix).")
        else:
            add("unknown_uae_mobile_prefix",
                "UAE mobile prefix that is not allocated",
                f"{local[:3]} is not a known UAE mobile prefix "
                "(050/052/054/055/056/058)", 30)
    elif local and len(local) == 9 and local[:2] in UAE_LANDLINE_AREAS:
        notes.append(f"Valid UAE landline format ({local[:2]} area).")
    elif digits.startswith("971") and len(digits) >= 11:
        add("uae_number_format_mismatch",
            "Claims UAE country code but matches no UAE number format",
            f"+{digits} is neither a UAE mobile nor landline pattern", 35)
    elif had_plus and not digits.startswith("971"):
        notes.append("International number (non-UAE). Official UAE bodies "
                     "do not call residents from foreign numbers about "
                     "fines, accounts or IDs.")
        if len(digits) >= 11:
            add("foreign_number_uae_context",
                "Foreign number in a UAE scam context",
                "Treat unsolicited foreign calls about UAE fines/accounts "
                "as impersonation until verified via official channels", 15)

    if not evidence:
        # Not on the official allowlist and no reputation data: unknown is
        # not the same as safe.
        add("unverified_number",
            "Unverified number — not an official helpline",
            "Number is not an official helpline and has no reputation "
            "data — treat unknown callers with caution; absence of "
            "evidence is not proof of safety",
            15)
    return _finish(AGENT_PHONE, evidence, notes)


def qr_agent(req: AnalysisRequest) -> AgentResult:
    payload = (req.qr_payload or "").strip()
    if not payload:
        return _finish(AGENT_QR, [], ["No QR payload supplied."])
    evidence: list[Evidence] = []
    notes = ["QR payload decoded and routed through the URL/text agents; "
             "QR codes hide their destination until scanned (quishing)."]

    def add(code: str, title: str, detail: str, points: int) -> None:
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points, agent=AGENT_QR))

    lower = payload.lower()
    if lower.startswith("wifi:"):
        add("qr_wifi_payload", "QR code joins a Wi-Fi network",
            "Attacker-controlled hotspots intercept traffic and harvest "
            "credentials", 35)
    elif lower.startswith(("sms:", "smsto:", "tel:")):
        add("qr_message_payload", "QR code starts a call or message",
            payload[:80], 25)
    elif lower.startswith(("bitcoin:", "ethereum:", "upi:", "payto:")):
        add("qr_payment_payload", "QR code requests a payment",
            payload[:80], 40)
    elif re.match(r"https?://", lower) or "." in payload.split("/")[0]:
        add("quishing_channel", "Link delivered by QR code (quishing)",
            "QR delivery bypasses link previews and email filters; the "
            "destination was scored by the URL agents", 15)
    else:
        add("qr_text_payload", "QR code carries plain text",
            payload[:80], 5)
    return _finish(AGENT_QR, evidence, notes)
