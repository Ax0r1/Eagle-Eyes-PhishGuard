"""Deterministic defensive agents.

Every agent is explainable: it emits weighted ``Evidence`` instead of an
opaque label. No agent executes an attachment or submits a form. The only
agents that touch the network are opt-in (``network_checks`` domain
intelligence and the SSRF-safe ``deep_scan`` sandbox, which fetches a page
as inert text without executing JavaScript or sending credentials).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import unquote, urlparse

from . import deep_scan as deep_scan_module
from . import domain_intel, threat_intel
from .phone import phone_agent, qr_agent
from .schemas import AgentResult, AnalysisRequest, Evidence

AGENT_URL = "url_domain"
AGENT_EMAIL = "email_auth"
AGENT_CONTENT = "content_brand"
AGENT_ATTACHMENT = "attachment"
AGENT_INTEL = "threat_intel"
AGENT_JOB = "job_scam"
AGENT_DOMAIN = "domain_intel"
AGENT_DEEP = "deep_scan"

# Brands commonly impersonated, mapped to their real domain(s). Detection is
# similarity-based, not a blocklist: a brand's legitimate domain (or any
# subdomain of it) scores nothing, while the brand name on an unrelated
# domain is flagged. UAE brands are first-class: local bank / telecom /
# government impersonation is the dominant fraud pattern for UAE residents.
BRANDS: dict[str, tuple[str, ...]] = {
    # Global
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com",),
    "apple": ("apple.com",),
    "google": ("google.com",),
    "amazon": ("amazon.com", "amazon.ae"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "telegram": ("telegram.org",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    # UAE banks & finance
    "emiratesnbd": ("emiratesnbd.com",),
    "bankfab": ("bankfab.com",),
    "firstabudhabibank": ("bankfab.com",),
    "adcb": ("adcb.com",),
    "mashreq": ("mashreqbank.com", "mashreq.com"),
    "mashreqbank": ("mashreqbank.com", "mashreq.com"),
    # UAE telecom, utilities, transport & post
    "emiratespost": ("emiratespost.ae",),
    "etisalat": ("etisalat.ae", "eand.com"),
    "eand": ("eand.com", "etisalat.ae"),
    "du": ("du.ae",),
    "dewa": ("dewa.gov.ae",),
    "salik": ("salik.ae",),
    "darb": ("darb.itc.gov.ae", "itc.gov.ae"),
    "rta": ("rta.ae",),
    # UAE government & police
    "uaegov": ("u.ae", "gov.ae"),
    "abudhabipolice": ("adpolice.gov.ae",),
    "adpolice": ("adpolice.gov.ae",),
    "dubaipolice": ("dubaipolice.gov.ae",),
    # UAE airlines & retail
    "emirates": ("emirates.com",),
    "flydubai": ("flydubai.com",),
    "airarabia": ("airarabia.com",),
    "noon": ("noon.com",),
    "uaepass": ("uaepass.ae",),
    "aramex": ("aramex.com",),
    "adib": ("adib.ae",),
    "dib": ("dib.ae",),
    "rakbank": ("rakbank.ae",),
    "icp": ("icp.gov.ae",),
    "mohre": ("mohre.gov.ae",),
    "talabat": ("talabat.com",),
    "careem": ("careem.com",),
    # Wider Gulf (Saudi/Qatar/Kuwait impersonation reaches UAE residents)
    "alrajhi": ("alrajhibank.com.sa",),
    "stc": ("stc.com.sa",),
    "ooredoo": ("ooredoo.qa", "ooredoo.com"),
    "zain": ("zain.com", "kw.zain.com"),
    # Official domains that merely contain another brand's name
    "emiratesrc": ("emiratesrc.ae",),
}

# Display-name / message-text aliases (incl. Arabic) -> BRANDS key, so a
# sender calling itself "شرطة أبوظبي" or "Emirates NBD" from a random domain
# is caught even though the domain token never appears in the text.
BRAND_ALIASES: dict[str, str] = {
    "emirates nbd": "emiratesnbd",
    "first abu dhabi bank": "bankfab",
    "abu dhabi commercial bank": "adcb",
    "mashreq bank": "mashreq",
    "emirates post": "emiratespost",
    "abu dhabi police": "abudhabipolice",
    "dubai police": "dubaipolice",
    "emirates airline": "emirates",
    "air arabia": "airarabia",
    "بنك الإمارات دبي الوطني": "emiratesnbd",
    "بنك أبوظبي الأول": "bankfab",
    "بنك أبوظبي التجاري": "adcb",
    "بنك المشرق": "mashreq",
    "بريد الإمارات": "emiratespost",
    "اتصالات": "etisalat",
    "هيئة كهرباء ومياه دبي": "dewa",
    "سالك": "salik",
    "شرطة أبوظبي": "abudhabipolice",
    "شرطة دبي": "dubaipolice",
    "طيران الإمارات": "emirates",
    "فلاي دبي": "flydubai",
    "العربية للطيران": "airarabia",
    "الهوية الرقمية": "uaepass",
    "أرامكس": "aramex",
    "هيئة الطرق والمواصلات": "rta",
    "بنك أبوظبي الإسلامي": "adib",
    "بنك دبي الإسلامي": "dib",
    "طلبات": "talabat",
    "كريم": "careem",
    "مصرف الراجحي": "alrajhi",
    "emirates red crescent": "emiratesrc",
    "الهلال الأحمر الإماراتي": "emiratesrc",
}

ALL_BRAND_DOMAINS = {d for domains in BRANDS.values() for d in domains}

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
    "تحقق من حسابك", "أدخل الرمز", "كلمة السر", "أرسل الرمز",
    "رمز التأكيد", "رقم البطاقة", "card number", "cvv",
    "send the code", "share the otp", "share your otp",
    "bank details", "بياناتك البنكية",
)
# Explicit secrets: asking for one under time pressure is a compound signal.
SECRET_WORDS = (
    "password", "otp", "one-time code", "verification code", "cvv",
    "card number", "كلمة المرور", "كلمة السر", "رمز التحقق",
    "رمز التأكيد", "أدخل الرمز", "أرسل الرمز", "رقم البطاقة",
    "رمز عبور", "کد تأیید", "کد تایید",
)
URGENCY_WORDS = (
    "urgent", "immediately", "within 24 hours", "account suspended",
    "account will be closed", "final warning", "act now", "limited time",
    "فوری", "بلافاصله", "حساب شما مسدود", "آخرین اخطار",
    "عاجل", "فوراً", "فورا", "سيتم إغلاق حسابك", "تم تعليق حسابك",
    "آخر تحذير", "خلال 24 ساعة", "الحين", "آخر فرصة", "قبل ما يتسكر",
    "بيتسكر", "ينتهي اليوم", "today only", "expires today",
    "action required", "immediate action",
)
PAYMENT_WORDS = (
    "gift card", "wire transfer", "bitcoin", "crypto payment",
    "pay the fee", "outstanding payment", "کارت هدیه", "واریز کنید",
    "ادفع الرسوم", "رسوم التسجيل", "تحويل بنكي", "بطاقة هدايا",
    "pay now", "ادفع الحين", "حوّل المبلغ", "bank transfer",
    "processing fee", "claim fee", "رسوم الاستلام",
    "pay aed", "ادفع مبلغ", "سدد الآن", "سدد الحين",
)

# Gulf/UAE scam-pattern families. A family phrase alone is deliberately
# below the warn threshold (25 < 35): legitimate fine/delivery/bank
# notices mention the same topics. It escalates when combined with a
# link to an unofficial domain and/or a credential/payment request,
# which is what separates a scam lure from a genuine notification.
# Phrases include Gulf dialect (الحين، بيتسكر، طردك محجوز) alongside
# Modern Standard Arabic and English.
SCAM_PATTERNS: tuple[tuple[str, str, int, tuple[str, ...]], ...] = (
    ("delivery_fee_scam", "Delivery / customs fee lure", 25, (
        "parcel is held", "package is held", "held at customs",
        "customs fee", "delivery fee", "redelivery fee",
        "pay to release your parcel", "release your shipment",
        "shipment is waiting", "parcel is waiting", "package is waiting",
        "shipment is on hold", "package on hold", "delivery charge",
        "طردك محجوز", "شحنتك محجوزة", "رسوم جمركية", "رسوم الشحن",
        "رسوم توصيل", "ادفع رسوم التوصيل", "لتحرير طردك",
        "بسته شما توقیف", "هزینه گمرک",
    )),
    ("traffic_fine_scam", "Traffic fine / toll penalty lure", 25, (
        "traffic fine", "unpaid fine", "fine is overdue",
        "salik fine", "darb fine", "pay your fine",
        "مخالفة مرورية", "عليك مخالفة", "غرامة مرورية",
        "مخالفة سالك", "مخالفة درب", "سدد المخالفة", "ادفع المخالفة",
        "جریمه رانندگی",
    )),
    ("bank_freeze_kyc_scam", "Bank freeze / KYC update lure", 25, (
        "account will be frozen", "account frozen", "freeze your account",
        "update your kyc", "kyc update", "kyc expired",
        "reactivate your account", "account has been blocked",
        "account is locked", "account locked", "unlock your account",
        "سيتم تجميد حسابك", "تجميد الحساب", "حسابك بيتسكر",
        "حسابك مقفل", "تم قفل حسابك",
        "تحديث بياناتك البنكية", "حدّث بياناتك", "تفعيل حسابك",
        "تم حظر حسابك", "حساب شما مسدود",
    )),
    ("id_expiry_scam", "UAE PASS / Emirates ID expiry lure", 25, (
        "emirates id expires", "emirates id expired", "id renewal fee",
        "uae pass expires", "uae pass suspended", "renew your emirates id",
        "انتهت هويتك", "تجديد الهوية", "الهوية منتهية",
        "انتهاء الهوية الرقمية", "تم إيقاف الهوية الرقمية",
    )),
    ("telecom_points_scam", "Telecom points-expiry lure", 25, (
        "points expire", "points will expire", "points expiring",
        "redeem your points before", "نقاطك بتخلص", "نقاطك تنتهي",
        "انتهاء النقاط", "استبدل نقاطك قبل",
    )),
    ("investment_doubling_scam", "Investment doubling / guaranteed-return lure", 35, (
        "double your money", "double your investment", "guaranteed profit",
        "guaranteed returns", "ضاعف فلوسك", "ضاعف استثمارك",
        "أرباح مضمونة", "ربح مضمون", "استثمر وضاعف",
        "عوائد مضمونة", "أرباح شهرية مضمونة", "deposit and earn",
        "سود تضمینی", "پولت رو دو برابر",
    )),
    ("task_scam", "Like-and-earn / WhatsApp task scam", 35, (
        "like videos and earn", "earn by liking", "complete tasks and earn",
        "earn daily from your phone", "part-time job on whatsapp",
        "مهام واتساب", "اربح من الهاتف", "شغل من البيت براتب يومي",
        "اكسب يومياً من جوالك", "مهام بسيطة واربح",
    )),
    ("prize_lottery_scam", "Prize / lottery lure", 35, (
        "you have won", "you won a prize", "claim your prize",
        "won aed", "lucky winner", "you are a winner",
        "فزت بجائزة", "ربحت جائزة", "استلم جائزتك", "تم اختيارك للفوز",
        "مبروك فزت", "برنده جایزه",
    )),
    ("utility_disconnection_scam", "Utility disconnection lure", 25, (
        "electricity will be disconnected", "service will be disconnected",
        "disconnection notice", "قطع الكهرباء", "سيتم قطع الخدمة",
        "فصل الخدمة", "قطع الماء والكهرباء",
    )),
    ("school_visa_fee_scam", "School / visa fee lure", 20, (
        "pay school fees", "school fees via", "visa fee payment",
        "pay your visa fee", "visa will be cancelled", "residency visa will",
        "سيتم إلغاء تأشيرتك", "إلغاء الإقامة",
        "رسوم المدرسة عبر", "ادفع رسوم التأشيرة",
        "رسوم التأشيرة", "تجديد التأشيرة عبر الرابط",
    )),
    ("charity_pressure_scam", "Charity donation pressure lure", 20, (
        "donate now", "urgent donation", "تبرع الحين", "تبرع الآن",
        "صدقة عاجلة", "ساعد الأيتام الآن", "donate urgently",
    )),    ("rental_deposit_scam", "Rental / property deposit scam", 35, ("deposit before viewing", "pay deposit to reserve the apartment", "reservation deposit for the flat", "عربون قبل المعاينة", "ادفع العربون لحجز الشقة", "حجز الشقة بعربون")),
    ("crypto_trading_scam", "Crypto / forex trading platform scam", 35, ("crypto trading platform", "forex signals guaranteed", "trading robot profit", "منصة تداول العملات", "إشارات فوركس مضمونة", "روبوت تداول")),
    ("romance_pig_butchering_scam", "Romance / pig-butchering scam", 35, ("my dear i am stuck at customs", "send money for my ticket to dubai", "حبيبي أنا عالق في الجمارك", "أرسل مال تذكرة السفر")),
    ("sextortion_blackmail_scam", "Sextortion / blackmail scam", 40, ("pay or i will publish your photos", "i have your private photos", "ادفع وإلا سأنشر صورك", "عندي صورك الخاصة")),
    ("fake_police_arrest_scam", "Fake police / arrest warrant scam", 40, ("arrest warrant against you", "you are under investigation pay", "مذكرة قبض بحقك", "أنت تحت التحقيق ادفع", "سيتم القبض عليك")),
    ("remote_access_app_scam", "Remote-access app installation scam", 40, ("install anydesk", "install teamviewer", "download the support app", "ثبت تطبيق الدعم", "حمّل تطبيق التحكم")),
    ("sim_swap_scam", "SIM swap / eSIM scam", 35, ("your sim will be deactivated", "upgrade your sim card now", "سيتم إيقاف شريحتك", "حدّث شريحتك الآن")),
    ("qr_parking_scam", "Fake QR parking / meter scam", 30, ("scan to pay parking", "parking qr code payment", "امسح لدفع المواقف", "رمز دفع المواقف")),
    ("refund_overpayment_scam", "Refund / overpayment scam", 30, ("refund is waiting for you", "claim your refund", "tax refund pending", "استرداد بانتظارك", "استلم مبلغ الاسترداد", "رد الضريبة")),
    ("online_shopping_scam", "Fake online store / non-delivery scam", 30, ("90% off today only", "flash sale pay by transfer", "خصم 90% اليوم فقط", "ادفع بالتحويل قبل نفاد الكمية")),
    ("gold_jewellery_scam", "Fake gold / jewellery sale scam", 30, ("gold at half price", "cheap gold bars for sale", "ذهب بنصف السعر", "سبائك ذهب رخيصة")),
    ("insurance_renewal_scam", "Fake insurance renewal scam", 25, ("your insurance expired renew now", "car insurance renewal offer", "انتهى تأمينك جدد الآن", "تجديد تأمين السيارة")),
    ("company_setup_scam", "Fake company setup / licence scam", 30, ("company setup in one day no fees", "trade licence without office", "تأسيس شركة في يوم واحد", "رخصة تجارية بدون مكتب")),
    ("golden_visa_scam", "Golden Visa / residency scam", 30, ("golden visa guaranteed approval", "fast residency for a fee", "إقامة ذهبية مضمونة", "إقامة سريعة مقابل رسوم")),
    ("charity_zakat_scam", "Fake charity / zakat scam", 25, ("zakat donation urgent", "تبرع زكاة عاجل", "صدقة جارية ادفع الآن")),
    ("loan_approval_scam", "Fake loan / credit approval scam", 30, ("loan approved without salary certificate", "instant loan no documents", "قرض معتمد بدون شهادة راتب", "تمويل فوري بدون مستندات")),
    ("debt_relief_scam", "Debt relief / credit repair scam", 30, ("we clear your debts legally", "remove your credit record", "نسدد ديونك قانونياً", "نمسح سجلك الائتماني")),
    ("travel_hotel_scam", "Fake travel / hotel deal scam", 30, ("luxury hotel 80% off pay now", "cheap flight tickets whatsapp", "فندق فاخر بخصم كبير ادفع الآن", "تذاكر طيران رخيصة")),
    ("chalet_rental_scam", "Fake chalet / holiday home scam", 30, ("chalet for rent deposit whatsapp", "شاليه للإيجار عربون", "استراحة للإيجار ادفع العربون")),
    ("car_sale_scam", "Fake car sale / deposit scam", 30, ("car for sale deposit to reserve", "سيارة للبيع ادفع العربون", "احجز السيارة بعربون")),
    ("domestic_worker_scam", "Fake domestic worker / maid agency scam", 30, ("maid available pay agency fee", "عاملة منزلية ادفع رسوم المكتب", "خادمة متوفرة ادفع الآن")),
    ("tuition_tutor_scam", "Fake tuition / course certificate scam", 25, ("certificate without exam", "degree without studying", "شهادة بدون امتحان", "درجة علمية بدون دراسة")),
    ("health_medicine_scam", "Fake medicine / clinic scam", 30, ("miracle cure guaranteed", "weight loss medicine whatsapp", "علاج معجزة مضمون", "دواء تخسيس عبر واتساب")),
    ("inheritance_scam", "Inheritance / unclaimed money scam", 35, ("unclaimed inheritance in your name", "late relative left you millions", "ميراث غير مطالب به باسمك", "قريبك ترك لك ملايين")),
    ("atm_card_skim_scam", "Card replacement / ATM scam", 35, ("your card will be replaced confirm pin", "confirm your pin to activate card", "سيتم استبدال بطاقتك أكد الرقم السري")),
    ("whatsapp_takeover_scam", "WhatsApp verification-code takeover scam", 40, ("send me the code you received", "whatsapp verification code i sent", "أرسل لي الرمز الذي وصلك", "رمز تحقق واتساب")),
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


_MULTI_SUFFIXES = {
    "gov.ae", "ac.ae", "sch.ae", "org.ae", "mil.ae", "net.ae", "co.ae",
    "co.uk", "org.uk", "com.au", "com.br", "co.in", "com.sa", "com.eg",
}


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _sld(host: str) -> str:
    registrable = _registrable(host)
    return registrable.split(".")[0]


def _ev(agent: str, code: str, title: str, detail: str, points: int) -> Evidence:
    return Evidence(code=code, title=title, detail=detail, points=points, agent=agent)


def _finish(agent: str, evidence: list[Evidence], notes: list[str]) -> AgentResult:
    score = max(0, min(100, sum(e.points for e in evidence)))
    confidence = 0.9 if evidence else 0.55
    return AgentResult(
        agent=agent, score=score, confidence=confidence,
        evidence=evidence, notes=notes,
    )


def _brand_in_host(brand: str, host: str, squashed: str) -> bool:
    """Is ``brand`` present in ``host`` as a name, not by accident?

    Short brands (du, fab, rta) must appear as a whole label or a
    hyphen-delimited part, otherwise "dubai" would trip "du" and
    "fabric" would trip "fab".
    """
    if len(brand) > 3:
        return brand in squashed
    return any(
        label == brand or label.startswith(f"{brand}-")
        or label.endswith(f"-{brand}")
        for label in host.split(".")
    )


def _claimed_brands(text: str) -> list[str]:
    """Brands a message/sender claims to be, incl. Arabic display names."""
    lowered = text.lower()
    squashed = re.sub(r"[^a-z0-9]", "", lowered)
    claimed = {
        brand for brand in BRANDS
        if len(brand) >= 4 and brand in squashed
    }
    claimed.update(
        brand for alias, brand in BRAND_ALIASES.items() if alias in lowered)
    return sorted(claimed, key=len, reverse=True)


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
                "Text before '@' is not the destination", 40))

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
                host, 35))

        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            evidence.append(_ev(
                AGENT_URL, "risky_tld", "High-abuse top-level domain",
                f".{tld}", 10))

        # Subdomain depth beyond the registrable domain, so legitimate
        # www.dewa.gov.ae / www.adpolice.gov.ae are not penalised.
        extra_labels = len(host.split(".")) - len(_registrable(host).split("."))
        if extra_labels >= 2:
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
                raw[:120], 12))

        path = unquote(parsed.path + "?" + parsed.query).lower()
        if any(w in path for w in ("login", "signin", "verify", "secure",
                                   "account", "update", "confirm", "wallet")):
            evidence.append(_ev(
                AGENT_URL, "credential_path", "Credential-themed URL path",
                parsed.path[:120], 15))

        # Brand impersonation: brand string present, but not on its real
        # domain. A legitimate brand domain (or subdomain) is never flagged,
        # and only the longest matching brand is reported, so e.g.
        # emiratesnbd.com does not also trip the "emirates" airline check.
        registrable = _registrable(host)
        if registrable not in ALL_BRAND_DOMAINS:
            squashed = re.sub(r"[^a-z0-9]", "", host)
            leet = squashed.translate(str.maketrans(
                {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}))
            matches = [
                brand for brand in BRANDS
                if _brand_in_host(brand, host, squashed)
                or (len(brand) > 3 and brand in leet)
            ]
            if matches:
                brand = max(matches, key=len)
                evidence.append(_ev(
                    AGENT_URL, "brand_in_domain",
                    f"Brand name '{brand}' used on an unrelated domain",
                    f"{host} is not {' / '.join(BRANDS[brand])}", 50))
            else:
                squashed_sld = re.sub(r"[^a-z0-9]", "", _sld(host))
                for brand, real_domains in BRANDS.items():
                    if len(brand) < 5:
                        continue  # short names typosquat-match everything
                    ratio = SequenceMatcher(None, squashed_sld, brand).ratio()
                    if ratio >= 0.82:
                        evidence.append(_ev(
                            AGENT_URL, "typosquat",
                            f"Domain resembles '{brand}' (possible typosquat)",
                            f"{host} vs {' / '.join(real_domains)}", 30))
                        break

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
            f"From @{sender_domain}, Reply-To @{reply_domain}", 35))
    if sender_domain and return_domain and _registrable(sender_domain) != _registrable(return_domain):
        evidence.append(_ev(
            AGENT_EMAIL, "return_path_mismatch", "Return-Path domain differs from From",
            f"From @{sender_domain}, Return-Path @{return_domain}", 15))

    # Display-name spoofing: "PayPal Support <x@random-domain>"
    display = sender.split("<")[0] if "<" in sender else ""
    claimed = _claimed_brands(display)
    if claimed:
        brand = claimed[0]
        if sender_domain and _registrable(sender_domain) not in BRANDS[brand]:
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
            ", ".join(cred[:4]), 30))
    urgency = hits(URGENCY_WORDS)
    if urgency:
        evidence.append(_ev(
            AGENT_CONTENT, "urgency", "Urgency / threat language",
            ", ".join(urgency[:4]), 20))
    payment = hits(PAYMENT_WORDS)
    if payment:
        evidence.append(_ev(
            AGENT_CONTENT, "payment_request", "Unusual payment request",
            ", ".join(payment[:4]), 25))

    # Explicit secret + time pressure: the classic OTP-harvest compound.
    if hits(SECRET_WORDS) and urgency:
        evidence.append(_ev(
            AGENT_CONTENT, "credential_urgency_compound",
            "Asks for a secret under time pressure",
            "Legitimate providers never demand codes urgently", 15))

    # Gulf/UAE scam-pattern families (see SCAM_PATTERNS). A family alone
    # stays below the warn threshold; an unofficial link and/or a
    # credential/payment request escalates it.
    matched_patterns = []
    for code, title, points, phrases in SCAM_PATTERNS:
        found = hits(phrases)
        if found:
            matched_patterns.append(code)
            evidence.append(_ev(
                AGENT_CONTENT, code, title, ", ".join(found[:3]), points))
    if matched_patterns:
        urls_now = extract_urls(req)
        unofficial = [
            u for u in urls_now
            if (urlparse(u).hostname or "") not in SHORTENERS
            and _registrable(urlparse(u).hostname or "")
            not in ALL_BRAND_DOMAINS
            and not (urlparse(u).hostname or "").endswith(".gov.ae")
            and _registrable(urlparse(u).hostname or "") not in {"u.ae", "gov.ae"}
        ]
        if unofficial:
            evidence.append(_ev(
                AGENT_CONTENT, "scam_pattern_unofficial_link",
                "Scam pattern links to an unofficial domain",
                (urlparse(unofficial[0]).hostname or "")[:80], 15))
        if cred or payment:
            evidence.append(_ev(
                AGENT_CONTENT, "scam_pattern_escalation",
                "Scam pattern combined with credential/payment request",
                ", ".join(matched_patterns[:3]), 10))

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
    claimed = _claimed_brands(text)
    if claimed:
        brand = claimed[0]
        real_domains = BRANDS[brand]
        if urls and all(
            _registrable(urlparse(u).hostname or "") not in real_domains
            for u in urls
        ):
            evidence.append(_ev(
                AGENT_CONTENT, "brand_claim_mismatch",
                f"Message claims to be '{brand}' but links elsewhere",
                f"No link points to {' / '.join(real_domains)}", 25))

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
                "Executable / script attachment", name, 65))
        if ext in MACRO_EXTS:
            evidence.append(_ev(
                AGENT_ATTACHMENT, "macro_document",
                "Macro-enabled Office document", name, 35))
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
# 5. Threat-intel agent (operator-supplied local feed; never auto-downloaded)
# --------------------------------------------------------------------------- #
def threat_intel_agent(req: AnalysisRequest,
                       blocklisted_domains: set[str] | None = None,
                       feed: threat_intel.ThreatFeed | None = None
                       ) -> AgentResult:
    """Match URLs against a known-bad feed imported from a local file.

    The feed comes from ``PHISHGUARD_THREAT_FEED`` (txt/CSV/URLhaus CSV)
    unless injected. With no feed configured this is a note only.
    """
    evidence: list[Evidence] = []
    if feed is None and blocklisted_domains:
        feed = threat_intel.ThreatFeed(
            domains={d.lower() for d in blocklisted_domains},
            source="injected blocklist", entries=len(blocklisted_domains))
    if feed is None:
        feed = threat_intel.configured_feed()
    if feed is None:
        return _finish(AGENT_INTEL, evidence, [
            ("No threat-intel feed configured: set PHISHGUARD_THREAT_FEED "
             "to a local txt/CSV/URLhaus feed file to enable matching.")])
    if feed.error:
        return _finish(AGENT_INTEL, evidence,
                       [f"Threat-intel feed unavailable: {feed.error}"])

    notes = [(f"Threat-intel feed: {feed.entries} indicators "
              f"from {feed.source or 'local file'}.")]
    titles = {
        "exact_url": "URL is listed verbatim in the threat-intel feed",
        "domain": "Domain is listed in the threat-intel feed",
        "subdomain": "Subdomain of a domain listed in the threat-intel feed",
    }
    for raw in extract_urls(req):
        matched = feed.match(raw)
        if matched:
            kind, points = matched
            evidence.append(_ev(
                AGENT_INTEL, f"feed_{kind}", titles[kind], raw[:160], points))
    return _finish(AGENT_INTEL, evidence, notes)


# --------------------------------------------------------------------------- #
# 6. Job-scam agent (recruitment fraud, incl. Arabic ads)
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
    Arabic social-media job ads.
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

    if any(w in text for w in ("passport", "جواز السفر", "گذرنامه")):
        evidence.append(_ev(
            AGENT_JOB, "passport_request",
            "Asks applicants for a passport copy",
            "High identity-theft risk; legitimate employers verify "
            "documents through official channels", 15))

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


# --------------------------------------------------------------------------- #
# 7. Domain-intelligence agent (opt-in live DNS / TLS / RDAP checks)
# --------------------------------------------------------------------------- #
def _score_domain_findings(findings) -> list[Evidence]:
    """Calibrated scoring: a legit, established domain scores ~0."""
    evidence: list[Evidence] = []
    host = findings.domain
    age = findings.domain_age_days
    if age is not None and age < 30:
        evidence.append(_ev(
            AGENT_DOMAIN, "domain_very_new",
            "Domain registered less than 30 days ago",
            f"{host} registered {findings.registered_on} ({age} days)", 35))
    elif age is not None and age < 180:
        evidence.append(_ev(
            AGENT_DOMAIN, "domain_new",
            "Domain registered less than 6 months ago",
            f"{host} registered {findings.registered_on} ({age} days)", 18))

    if findings.dns_resolves is False:
        evidence.append(_ev(
            AGENT_DOMAIN, "dns_no_resolution",
            "Domain does not resolve in DNS", host, 20))

    if findings.tls_expired:
        evidence.append(_ev(
            AGENT_DOMAIN, "tls_expired", "TLS certificate is expired",
            host, 25))
    elif findings.tls_self_signed:
        evidence.append(_ev(
            AGENT_DOMAIN, "tls_self_signed",
            "TLS certificate is self-signed / untrusted", host, 20))

    cert_age = findings.tls_cert_age_days
    if cert_age is not None and cert_age < 14:
        evidence.append(_ev(
            AGENT_DOMAIN, "tls_cert_very_new",
            "TLS certificate issued less than 14 days ago",
            f"{host} issuer: {findings.tls_issuer or 'unknown'}", 8))
    return evidence


def domain_intel_agent(req: AnalysisRequest) -> AgentResult:
    """Live domain checks, only when the caller opted in.

    Without ``network_checks`` this agent performs no network activity at
    all. With it, at most three distinct hosts are inspected via DNS, a
    TLS handshake and RDAP — the suspicious page is never fetched.
    """
    if not req.network_checks:
        return _finish(AGENT_DOMAIN, [], [
            ("Network checks off: enable network_checks for live "
             "DNS/TLS/RDAP domain intelligence.")])

    hosts: list[str] = []
    for raw in extract_urls(req):
        host = (urlparse(raw if "://" in raw else f"https://{raw}")
                .hostname or "").lower()
        if host and host not in hosts:
            hosts.append(host)
    if not hosts:
        return _finish(AGENT_DOMAIN, [], ["No domain to inspect."])

    evidence: list[Evidence] = []
    notes: list[str] = []
    for host in hosts[:3]:
        findings = domain_intel.inspect_domain(_registrable(host))
        evidence.extend(_score_domain_findings(findings))
        notes.extend(f"{findings.domain}: {note}" for note in findings.notes)
        if findings.domain_age_days is not None:
            notes.append(
                f"{findings.domain}: age {findings.domain_age_days} days"
                + (f", registrar {findings.registrar}"
                   if findings.registrar else ""))
    return _finish(AGENT_DOMAIN, evidence, notes)


# --------------------------------------------------------------------------- #
# 8. Deep-scan sandbox agent (opt-in SSRF-safe page inspection)
# --------------------------------------------------------------------------- #
def _score_deep_scan(findings) -> list[Evidence]:
    evidence: list[Evidence] = []
    host = findings.final_host
    registrable = _registrable(host) if host else ""
    claimed = _claimed_brands(f"{findings.title}\n{findings.text_sample}")
    unrelated_claims = [b for b in claimed
                        if registrable not in BRANDS[b]]
    brand = unrelated_claims[0] if unrelated_claims else None

    password_forms = [f for f in findings.forms if f.has_password]
    sensitive_forms = [f for f in findings.forms
                       if f.has_password or f.has_otp or f.has_card]

    if password_forms and brand:
        evidence.append(_ev(
            AGENT_DEEP, "deep_password_brand_impersonation",
            f"Password form on a page claiming to be '{brand}' "
            "from an unrelated domain",
            f"{host} is not {' / '.join(BRANDS[brand])}", 55))
    elif brand:
        evidence.append(_ev(
            AGENT_DEEP, "deep_brand_claim_unrelated",
            f"Page claims to be '{brand}' from an unrelated domain",
            f"{host} is not {' / '.join(BRANDS[brand])}", 35))
    elif password_forms:
        evidence.append(_ev(
            AGENT_DEEP, "deep_password_form",
            "Page contains a password form",
            f"{host} title: {findings.title[:80] or '(none)'}", 20))

    for form in sensitive_forms:
        if form.action_host and \
                _registrable(form.action_host) != registrable:
            evidence.append(_ev(
                AGENT_DEEP, "deep_form_posts_elsewhere",
                "Credential form submits to a different domain",
                f"{host} -> {form.action_host}", 40))
            break

    if any(f.has_card for f in findings.forms):
        evidence.append(_ev(
            AGENT_DEEP, "deep_card_fields",
            "Page asks for payment-card details", host, 35))
    if any(f.has_otp for f in findings.forms):
        evidence.append(_ev(
            AGENT_DEEP, "deep_otp_fields",
            "Page asks for a one-time code (OTP)", host, 35))

    if password_forms and findings.final_url.startswith("http://"):
        evidence.append(_ev(
            AGENT_DEEP, "deep_login_plain_http",
            "Login form served over plain HTTP (no TLS)", host, 35))

    for kind, target_host in (
            ("meta_refresh", findings.meta_refresh_host),
            ("js_redirect", findings.js_redirect_host)):
        if target_host and _registrable(target_host) != registrable:
            evidence.append(_ev(
                AGENT_DEEP, f"deep_{kind}_elsewhere",
                f"Page redirects ({kind.replace('_', ' ')}) "
                "to a different domain",
                f"{host} -> {target_host}", 20))
    return evidence


def deep_scan_agent(req: AnalysisRequest) -> AgentResult:
    """Sandbox-inspect up to two URLs, only when the caller opted in.

    ``allow_private_hosts`` is deliberately never populated here: request
    data must not be able to aim the scanner at internal addresses.
    """
    if not req.deep_scan:
        return _finish(AGENT_DEEP, [], [
            ("Deep scan off: enable deep_scan for SSRF-safe sandbox "
             "inspection of the page and its forms.")])
    urls = extract_urls(req)
    if not urls:
        return _finish(AGENT_DEEP, [], ["No URL to deep-scan."])

    evidence: list[Evidence] = []
    notes: list[str] = []
    for raw in urls[:2]:
        findings = deep_scan_module.scan_url(raw)
        if findings.error:
            notes.append(f"{raw[:100]}: {findings.error}")
            continue
        evidence.extend(_score_deep_scan(findings))
        notes.append(
            f"{findings.final_host}: HTTP {findings.status}, "
            f"title '{findings.title[:60] or '(none)'}', "
            f"{len(findings.forms)} form(s), "
            f"{len(findings.redirect_chain) - 1} redirect(s)")
        notes.extend(f"{findings.final_host}: {n}" for n in findings.notes)
    return _finish(AGENT_DEEP, evidence, notes)



DETERMINISTIC_AGENTS = (
    url_domain_agent,
    email_auth_agent,
    content_brand_agent,
    attachment_agent,
    threat_intel_agent,
    job_scam_agent,
    domain_intel_agent,
    deep_scan_agent,
    phone_agent,
    qr_agent,
)
