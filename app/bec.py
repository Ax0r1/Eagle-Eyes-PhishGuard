"""Business Email Compromise (BEC) and payment-redirection agent (v4).

Defensive, offline, explainable. Scores the classic BEC playbook —
executive impersonation, urgent wire requests, changed bank details,
secrecy pressure, process bypass and gift-card errands — in English and
Arabic. A lone invoice or a lone IBAN is normal business and scores low;
the fraud signature is the *combination* (change + urgency + secrecy).
IBANs are checksum-validated (ISO 13616 mod-97) and only ever reported
redacted. Nothing is fetched, sent or executed.
"""

from __future__ import annotations

import re

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_BEC = "bec_payment_fraud"

# (code, title, points, phrases) — phrase hit = evidence. Arabic phrases
# cover Gulf business usage; matching is substring on lowercased text.
_SIGNALS: tuple[tuple[str, str, int, tuple[str, ...]], ...] = (
    ("bank_detail_change", "Bank / payment details changed", 40, (
        "bank details have changed", "bank details changed",
        "new bank account", "updated bank details",
        "updated payment instructions", "new payment instructions",
        "change of bank details", "use our new account",
        "pay to the new account", "remit to the new account",
        "تغيير الحساب البنكي", "حساب بنكي جديد", "تحديث بيانات الدفع",
        "بيانات بنكية جديدة", "حوّل إلى الحساب الجديد",
        "حول الى الحساب الجديد", "تغيير بيانات التحويل",
    )),
    ("urgent_wire", "Urgent wire / payment demand", 35, (
        "wire transfer today", "wire the funds", "urgent wire",
        "process the payment urgently", "payment must go out today",
        "transfer the funds immediately", "send the payment now",
        "حوالة عاجلة", "تحويل فوري", "حوّل المبلغ الآن",
        "حول المبلغ الان", "دفعة عاجلة اليوم",
    )),
    ("executive_impersonation", "Executive / CEO impersonation framing", 30, (
        "i am the ceo", "this is the ceo", "i'm the ceo",
        "from the ceo's office", "ceo office", "chief executive officer",
        "on behalf of the chairman", "the chairman asked",
        "أنا المدير التنفيذي", "مكتب الرئيس التنفيذي",
        "بتوجيه من رئيس مجلس الإدارة", "المدير العام يطلب",
    )),
    ("secrecy_pressure", "Secrecy pressure (do not tell / verify)", 25, (
        "keep this confidential", "strictly confidential",
        "do not tell anyone", "don't tell anyone", "between us",
        "do not discuss", "keep it secret",
        "سرية تامة", "لا تخبر أحدا", "لا تخبر أحداً", "بيننا فقط",
        "لا تناقش هذا مع أحد",
    )),
    ("process_bypass", "Approval / verification process bypass", 30, (
        "skip the approval", "bypass the process", "no need to verify",
        "do not call to confirm", "don't call to confirm",
        "without the usual approval", "ignore the procedure",
        "تجاوز الإجراءات", "دون موافقة", "لا تتصل للتأكيد",
        "بدون التحقق المعتاد",
    )),
    ("gift_card_errand", "Gift-card purchase errand", 35, (
        "buy gift cards", "purchase gift cards", "itunes cards",
        "google play cards", "steam cards", "gift cards and send",
        "scratch the cards", "send me the codes",
        "اشتر بطاقات هدايا", "بطاقات آيتونز", "بطاقات هدايا وأرسل",
        "أرسل لي الرموز",
    )),
    ("invoice_redirection", "Invoice payment redirection", 35, (
        "pay this invoice to", "invoice to the new account",
        "outstanding invoice must be paid to",
        "redirect the payment", "payment redirection",
        "سدد الفاتورة إلى الحساب", "تحويل سداد الفاتورة",
    )),
    ("safe_account_transfer", "Move money to a 'safe account'", 40, (
        "safe account", "secure account we provide",
        "حساب آمن", "الحساب الآمن",
    )),
)

_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?)\b")
_AMOUNT_RE = re.compile(
    r"(?:aed|usd|eur|درهم|دولار|ريال)\s?[\d,]{4,}|\b[\d,]{5,}\s?(?:aed|usd|eur|درهم)\b",
    re.IGNORECASE)


def _finish(evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return AgentResult(agent=AGENT_BEC, score=score,
                       confidence=0.9 if evidence else 0.55,
                       evidence=evidence, notes=notes)


def valid_iban(candidate: str) -> bool:
    """ISO 13616 mod-97 checksum. Format-only candidates that fail the
    checksum are not treated as real account identifiers."""
    compact = re.sub(r"\s", "", candidate).upper()
    if not (15 <= len(compact) <= 34) or not compact[:2].isalpha() \
            or not compact[2:4].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(c, 36)) if c.isalpha() else c for c in rearranged)
    return int(digits) % 97 == 1


def _redact_iban(compact: str) -> str:
    return f"{compact[:4]}…{compact[-4:]}"


def bec_agent(req: AnalysisRequest) -> AgentResult:
    text = "\n".join(p for p in (req.subject, req.text, req.image_text)
                     if p)
    sender = req.sender or ""
    if not text.strip() and not sender:
        return _finish([], ["No message text supplied for BEC analysis."])
    lowered = text.lower()
    evidence: list[Evidence] = []
    notes: list[str] = []
    fired: set[str] = set()

    def add(code: str, title: str, detail: str, points: int) -> None:
        if code in fired:
            return
        fired.add(code)
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points, agent=AGENT_BEC))

    for code, title, points, phrases in _SIGNALS:
        for phrase in phrases:
            if phrase in lowered:
                add(code, title, f"Matched: {phrase!r}", points)
                break

    # Executive display name on the sender line (not the body) counts too.
    display = sender.split("<")[0].lower()
    if re.search(r"\b(ceo|cfo|chairman|chief executive|المدير التنفيذي)\b",
                 display):
        add("executive_impersonation",
            "Executive / CEO impersonation framing",
            f"Sender display name: {sender[:80]!r}", 30)

    # Checksum-valid IBAN present. Alone it is routine (invoices print
    # IBANs); combined with a detail-change or urgency it is the payload.
    ibans = [re.sub(r"\s", "", m) for m in _IBAN_RE.findall(text.upper())]
    valid = [i for i in ibans if valid_iban(i)]
    if valid:
        add("iban_present", "Checksum-valid IBAN in message",
            ", ".join(_redact_iban(i) for i in valid[:3]), 15)
        if fired & {"bank_detail_change", "invoice_redirection",
                    "urgent_wire", "safe_account_transfer"}:
            add("iban_redirection_compound",
                "New IBAN supplied with change/urgency framing",
                "Payment-redirection fraud delivers the destination "
                "account in the same message that creates the urgency",
                25)
    elif ibans:
        notes.append("IBAN-shaped string present but checksum-invalid; "
                     "not treated as a real account identifier.")

    if _AMOUNT_RE.search(text) and fired & {"urgent_wire",
                                            "bank_detail_change"}:
        add("large_amount_pressure", "Large amount under time pressure",
            "High-value transfer requested with urgency/change framing", 10)

    if len(fired) >= 3:
        add("bec_playbook_compound", "Multiple BEC playbook elements",
            f"{len(fired)} independent BEC signals co-occur "
            f"({', '.join(sorted(fired))}); legitimate payment requests "
            "do not combine secrecy, urgency and changed details", 15)

    if not evidence:
        notes.append("No BEC / payment-redirection patterns matched.")
    return _finish(evidence, notes)
