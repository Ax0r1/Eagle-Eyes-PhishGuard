"""Voice-phishing (vishing) transcript agent (v4).

Analyses an *authorised* call transcript (or a victim's written account
of a call) for the vishing script: bank/police/government impersonation,
arrest or account-freeze threats, OTP harvesting, remote-access app
installation (AnyDesk / TeamViewer / QuickSupport), stay-on-the-line
secrecy, and transfer-to-safe-account instructions — English and Arabic.

The transcript is read from ``text`` / ``image_text``; no audio is
captured, recorded or fetched. Awareness framing ("we will never ask
for your OTP") suppresses the harvest signals so bank awareness
material and legitimate call summaries stay benign. A scheduled IT
support session mentioning a remote tool, without authority
impersonation or a secret ask, scores only the tool mention.
"""

from __future__ import annotations

from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_VOICE = "voice_vishing"

_SIGNALS: tuple[tuple[str, str, int, tuple[str, ...]], ...] = (
    ("authority_impersonation_call",
     "Caller impersonates bank / police / government", 30, (
        "calling from the bank", "calling from your bank",
        "this is the police", "calling from the police",
        "abu dhabi police", "dubai police", "ministry of interior",
        "central bank", "fraud department", "security department of",
        "أتصل من البنك", "نتصل من البنك", "شرطة أبوظبي", "شرطة دبي",
        "وزارة الداخلية", "المصرف المركزي", "قسم مكافحة الاحتيال",
        "إدارة الأمن في البنك",
     )),
    ("arrest_or_freeze_threat", "Arrest / freeze / legal threat on call", 30, (
        "arrest warrant", "you will be arrested", "legal action against you",
        "account will be frozen", "account has been frozen",
        "case has been filed against you", "deportation",
        "مذكرة اعتقال", "سيتم اعتقالك", "تجميد حسابك", "تم تجميد حسابك",
        "قضية مرفوعة ضدك", "إجراء قانوني ضدك",
     )),
    ("otp_harvest_call", "OTP / code harvesting on call", 45, (
        "tell me the code", "read me the code", "share the otp",
        "what is the otp", "code you received", "verification code we sent",
        "أخبرني بالرمز", "اقرأ لي الرمز", "شارك رمز التحقق",
        "ما هو رمز التحقق", "الرمز الذي وصلك",
     )),
    ("remote_access_install",
     "Remote-access app installation instructed", 40, (
        "install anydesk", "download anydesk", "install teamviewer",
        "download teamviewer", "quicksupport", "install the app i tell you",
        "screen sharing app", "ثبّت تطبيق", "ثبت تطبيق", "حمّل تطبيق",
        "حمل تطبيق", "تطبيق مشاركة الشاشة", "anydesk", "teamviewer",
     )),
    ("stay_on_line_secrecy", "Stay-on-the-line / secrecy instruction", 25, (
        "do not hang up", "don't hang up", "stay on the line",
        "do not tell your family", "don't tell anyone",
        "لا تغلق الخط", "ابق على الخط", "لا تخبر عائلتك",
        "لا تخبر أحدا", "لا تخبر أحداً",
     )),
    ("safe_account_call", "Transfer to 'safe account' instructed", 40, (
        "transfer to a safe account", "move your money to a safe",
        "secure account we will provide",
        "حوّل إلى حساب آمن", "حول الى حساب امن", "الحساب الآمن الذي",
     )),
    ("card_detail_harvest", "Card details harvested on call", 40, (
        "card number and cvv", "read your card number",
        "the three digits on the back", "expiry date and cvv",
        "رقم البطاقة ورمز", "اقرأ رقم بطاقتك", "الأرقام الثلاثة خلف البطاقة",
     )),
)

_AWARENESS = (
    "never ask", "will never ask", "do not share", "don't share",
    "never share", "we never request", "لن نطلب", "لا تشارك",
    "لا ترسل رمز", "hang up and call", "call the number on your card",
    "أغلق الخط واتصل",
)
_HARVEST_CODES = {"otp_harvest_call", "card_detail_harvest",
                  "remote_access_install", "safe_account_call"}


def _finish(evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    return AgentResult(agent=AGENT_VOICE, score=score,
                       confidence=0.9 if evidence else 0.55,
                       evidence=evidence, notes=notes)


def voice_agent(req: AnalysisRequest) -> AgentResult:
    transcript = "\n".join(p for p in (req.text, req.image_text) if p)
    if not transcript.strip():
        return _finish([], ["No call transcript supplied."])
    _call_cues = ("caller:", "agent:", "call transcript", "phone call", "مكالمة", "المتصل", "on the call", "stay on the line", "anydesk", "teamviewer")
    if not any(c in transcript.lower() for c in _call_cues):
        return _finish([], ["No call-transcript context; voice analysis skipped."])
    lowered = transcript.lower()
    awareness = any(p in lowered for p in _AWARENESS)
    evidence: list[Evidence] = []
    notes: list[str] = []
    fired: set[str] = set()

    def add(code: str, title: str, detail: str, points: int) -> None:
        if code in fired:
            return
        fired.add(code)
        evidence.append(Evidence(code=code, title=title, detail=detail,
                                 points=points, agent=AGENT_VOICE))

    for code, title, points, phrases in _SIGNALS:
        if awareness and code in _HARVEST_CODES:
            continue
        for phrase in phrases:
            if phrase in lowered:
                add(code, title, f"Matched: {phrase!r}", points)
                break

    if awareness and any(p in lowered for _, _, _, phrases in _SIGNALS
                         for p in phrases):
        notes.append("Vishing wording present in an awareness framing "
                     "('never ask' / 'hang up and call'); harvest "
                     "signals suppressed.")

    if "authority_impersonation_call" in fired and fired & _HARVEST_CODES:
        add("vishing_script_compound", "Full vishing script shape",
            "Authority impersonation combined with a harvest action "
            "(code, card, remote access or safe-account transfer) is "
            "the defining vishing pattern", 20)

    if not evidence and not notes:
        notes.append("No vishing script patterns matched the transcript.")
    return _finish(evidence, notes)
