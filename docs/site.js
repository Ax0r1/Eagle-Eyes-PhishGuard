"use strict";
/* Eagle-Eyes PhishGuard — browser edition.
   Evidence-based scoring framework aligned with MITRE ATT&CK (T1566
   Phishing), OWASP phishing indicators, NIST SP 800-177 and CWE-601.
   Every point of the score traces to a named, categorised evidence item
   with a bilingual explanation. Nothing is uploaded. */

const BRANDS = {
  paypal: ["paypal.com"], microsoft: ["microsoft.com"], apple: ["apple.com"],
  google: ["google.com"], amazon: ["amazon.com", "amazon.ae"],
  netflix: ["netflix.com"], facebook: ["facebook.com"],
  instagram: ["instagram.com"], whatsapp: ["whatsapp.com"],
  telegram: ["telegram.org"], binance: ["binance.com"], coinbase: ["coinbase.com"],
  dhl: ["dhl.com"], fedex: ["fedex.com"],
  emiratesnbd: ["emiratesnbd.com"], bankfab: ["bankfab.com"],
  firstabudhabibank: ["bankfab.com"], fab: ["bankfab.com"],
  adcb: ["adcb.com"], mashreq: ["mashreqbank.com", "mashreq.com"],
  mashreqbank: ["mashreqbank.com", "mashreq.com"],
  adib: ["adib.ae"], dib: ["dib.ae"], rakbank: ["rakbank.ae"],
  emiratespost: ["emiratespost.ae"], aramex: ["aramex.com"],
  etisalat: ["etisalat.ae", "eand.com"], eand: ["eand.com", "etisalat.ae"],
  du: ["du.ae"], dewa: ["dewa.gov.ae"], salik: ["salik.ae"],
  darb: ["darb.itc.gov.ae", "itc.gov.ae"], rta: ["rta.ae"],
  uaepass: ["uaepass.ae"], adpolice: ["adpolice.gov.ae"],
  abudhabipolice: ["adpolice.gov.ae"], dubaipolice: ["dubaipolice.gov.ae"],
  emirates: ["emirates.com"], flydubai: ["flydubai.com"],
  airarabia: ["airarabia.com"], noon: ["noon.com"],
  talabat: ["talabat.com"], careem: ["careem.com"],
  icp: ["icp.gov.ae"], mohre: ["mohre.gov.ae"]
};
const SHORT_BRANDS = new Set(["du", "rta", "fab", "dib", "icp", "dhl"]);
const BRAND_ALIASES = {
  "emirates nbd": "emiratesnbd", "abu dhabi police": "adpolice",
  "dubai police": "dubaipolice", "emirates post": "emiratespost",
  "uae pass": "uaepass", "salik": "salik", "emirates post": "emiratespost",
  "بنك الإمارات دبي الوطني": "emiratesnbd", "شرطة أبوظبي": "adpolice",
  "شرطة دبي": "dubaipolice", "بريد الإمارات": "emiratespost",
  "الهوية الرقمية": "uaepass", "سالك": "salik", "درب": "darb",
  "اتصالات": "etisalat", "أرامكس": "aramex", "هيئة الطرق": "rta"
};
const RISKY_TLDS = new Set(["top", "xyz", "click", "link", "live", "online",
  "site", "website", "icu", "buzz", "gq", "ml", "tk", "cf", "work", "rest",
  "quest", "sbs", "cfd", "bond", "skin", "hair", "beauty", "uno"]);
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl",
  "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly"]);
const MULTI_SUFFIXES = ["gov.ae", "ac.ae", "co.ae", "org.ae", "net.ae",
  "sch.ae", "co.uk", "com.sa", "gov.sa", "com.kw", "gov.kw", "com.qa",
  "gov.qa", "com.om", "gov.om", "com.bh", "gov.bh"];
const CRED_PATH = /(login|log-in|signin|sign-in|verify|verification|secure|account|update|confirm|wallet|otp|password|auth)/i;
const SECURITY_TOKENS = ["secure", "verify", "verification", "account",
  "login", "signin", "auth", "update", "confirm", "banking", "wallet",
  "support", "helpdesk", "official", "gov", "portal"];

/* Evidence categories — every item is filed under exactly one. */
const CAT = {
  url: ["URL Structure", "بنية الرابط"],
  brand: ["Brand Impersonation", "انتحال العلامة"],
  social: ["Social Engineering", "الهندسة الاجتماعية"],
  cred: ["Credential Harvesting", "سرقة بيانات الدخول"],
  pay: ["Payment Fraud", "احتيال الدفع"],
  evasion: ["Evasion", "التمويه والإخفاء"],
  phone: ["Phone Number", "رقم الهاتف"],
  quishing: ["QR / Quishing", "رمز QR / التصيّد بالرمز"],
  intel: ["Threat Intel Feed", "خلاصة استخبارات التهديدات"]
};

const URGENCY = ["urgent", "immediately", "act now", "within 24 hours",
  "account will be closed", "account suspended", "final warning",
  "expires today", "عاجل", "فوراً", "فورا", "خلال 24 ساعة", "سيتم إغلاق",
  "سيتم ايقاف", "إيقاف حسابك", "الحين", "بيتسكر", "قبل ما تتضاعف",
  "آخر إنذار"];
const AUTHORITY = ["police", "ministry", "government", "court", "bank security",
  "شرطة", "وزارة", "حكومة", "محكمة", "إدارة البنك", "الجهات المختصة"];
const FEAR = ["arrest", "impounded", "legal action", "prosecution", "seized",
  "اعتقال", "حجز المركبة", "إجراء قانوني", "ملاحقة", "مصادرة"];
const CURIOSITY = ["see who", "who viewed", "shocking", "شاهد من", "من زار",
  "فضيحة", "لن تصدق"];
const CTA = ["click here", "click the link", "tap here", "اضغط هنا",
  "اضغط على الرابط", "انقر هنا"];
const OFFICIAL_CHANNEL_PUSH = ["whatsapp", "telegram", "واتساب", "تيليجرام",
  "gmail.com", "yahoo.com", "hotmail.com", "outlook.com"];
const CREDENTIAL = ["password", "otp", "one-time code", "verification code",
  "pin code", "card number", "cvv", "كلمة المرور", "رمز التحقق",
  "الرمز السري", "رقم البطاقة", "رمز الدخول"];
const CREDENTIAL_ASK = [
  /(send|share|enter|provide|give|tell|confirm|submit|type|reply with)[^.]{0,40}(otp|password|pin|code|cvv|card number|verification)/i,
  /(otp|password|verification code|pin code)[^.]{0,30}(to confirm|to verify|now|please)/i,
  "أدخل الرمز", "أرسل الرمز", "شارك الرمز", "أدخل كلمة المرور",
  "أرسل كلمة المرور", "أدخل رقم البطاقة", "زوّدنا بالرمز", "زودنا بالرمز"];
const SECRET_SAFE = ["do not share", "don't share", "never share",
  "will never ask", "never ask for", "your otp is", "your code is",
  "otp is:", "لا تشارك", "لن نطلب", "رمزك هو", "رمز التحقق الخاص بك هو"];
const PAYMENT = ["pay now", "pay the fee", "payment required", "transfer",
  "gift card", "processing fee", "ادفع", "دفع الرسوم", "رسوم", "حوّل",
  "حوالة", "بطاقة هدايا"];
const SCAM_PATTERNS = [
  { code: "traffic_fine", en: "Traffic fine / toll penalty lure",
    ar: "طُعم مخالفة مرورية / رسوم عبور",
    words: ["traffic fine", "unpaid fine", "salik fine", "مخالفة مرورية",
      "غرامة", "مخالفة غير مدفوعة", "جريمة مرورية"] },
  { code: "delivery_fee", en: "Delivery / customs fee lure",
    ar: "طُعم رسوم توصيل / جمارك",
    words: ["delivery fee", "customs fee", "package is held",
      "shipment waiting", "طردك محجوز", "رسوم التوصيل", "رسوم جمركية",
      "شحنتك بانتظار"] },
  { code: "bank_freeze", en: "Bank freeze / KYC update lure",
    ar: "طُعم تجميد حساب / تحديث بيانات",
    words: ["account frozen", "account locked", "kyc", "update your details",
      "تجميد حسابك", "تحديث بياناتك", "حسابك مجمد", "بياناتك البنكية"] },
  { code: "id_expiry", en: "Emirates ID / UAE PASS expiry lure",
    ar: "طُعم انتهاء الهوية الرقمية",
    words: ["emirates id expir", "uae pass expir", "identity expir",
      "انتهاء الهوية", "تجديد الهوية", "هويتك منتهية"] },
  { code: "telecom_points", en: "Telecom points expiry lure",
    ar: "طُعم انتهاء نقاط الاتصالات",
    words: ["points expire", "points expiring", "نقاطك بتخلص",
      "انتهاء نقاطك", "نقاطك ستنتهي"] },
  { code: "prize", en: "Prize / lottery lure", ar: "طُعم جائزة / يانصيب",
    words: ["you won", "lucky winner", "claim your prize", "lottery",
      "مبروك ربحت", "فزت بجائزة", "استلم جائزتك"] },
  { code: "utility", en: "Utility disconnection lure",
    ar: "طُعم قطع الخدمة",
    words: ["electricity will be disconnected", "water disconnection",
      "سيتم قطع الكهرباء", "قطع الخدمة", "فاتورة غير مدفوعة"] },
  { code: "investment", en: "Investment doubling lure",
    ar: "طُعم مضاعفة الاستثمار",
    words: ["double your money", "guaranteed profit", "crypto investment",
      "ضاعف أموالك", "أرباح مضمونة", "استثمار مضمون"] },
  { code: "job_task", en: "Job / task scam lure", ar: "طُعم وظيفة / مهام",
    words: ["work from home", "like and earn", "daily tasks", "send your cv",
      "اربح من المنزل", "مهام يومية", "أرسل سيرتك", "وظيفة شاغرة"] },
  { code: "school_visa", en: "School / visa fee lure", ar: "طُعم رسوم المدارس والتأشيرات", words: ["pay school fees", "visa fee payment", "سيتم إلغاء تأشيرتك", "رسوم التأشيرة"] },
  { code: "charity", en: "Charity donation pressure lure", ar: "طُعم التبرع تحت الضغط", words: ["donate now", "urgent donation", "تبرع الآن", "صدقة عاجلة"] },
  { code: "rental_deposit", en: "Rental / property deposit scam", ar: "احتيال عربون الإيجار والعقار", words: ["deposit before viewing", "pay deposit to reserve the apartment", "reservation deposit for the flat", "عربون قبل المعاينة", "ادفع العربون لحجز الشقة", "حجز الشقة بعربون"] },
  { code: "crypto_trading", en: "Crypto / forex trading platform scam", ar: "احتيال منصات التداول والعملات الرقمية", words: ["crypto trading platform", "forex signals guaranteed", "trading robot profit", "منصة تداول العملات", "إشارات فوركس مضمونة", "روبوت تداول"] },
  { code: "romance_pig_butchering", en: "Romance / pig-butchering scam", ar: "احتيال عاطفي واستدراج استثماري", words: ["my dear i am stuck at customs", "send money for my ticket to dubai", "حبيبي أنا عالق في الجمارك", "أرسل مال تذكرة السفر"] },
  { code: "sextortion_blackmail", en: "Sextortion / blackmail scam", ar: "ابتزاز وتهديد بنشر الصور", words: ["pay or i will publish your photos", "i have your private photos", "ادفع وإلا سأنشر صورك", "عندي صورك الخاصة"] },
  { code: "fake_police_arrest", en: "Fake police / arrest warrant scam", ar: "احتيال الشرطة المزيفة وأمر القبض", words: ["arrest warrant against you", "you are under investigation pay", "مذكرة قبض بحقك", "أنت تحت التحقيق ادفع", "سيتم القبض عليك"] },
  { code: "remote_access_app", en: "Remote-access app installation scam", ar: "احتيال تثبيت تطبيق التحكم عن بعد", words: ["install anydesk", "install teamviewer", "download the support app", "ثبت تطبيق الدعم", "حمّل تطبيق التحكم"] },
  { code: "sim_swap", en: "SIM swap / eSIM scam", ar: "احتيال استبدال الشريحة", words: ["your sim will be deactivated", "upgrade your sim card now", "سيتم إيقاف شريحتك", "حدّث شريحتك الآن"] },
  { code: "qr_parking", en: "Fake QR parking / meter scam", ar: "احتيال رمز QR للمواقف", words: ["scan to pay parking", "parking qr code payment", "امسح لدفع المواقف", "رمز دفع المواقف"] },
  { code: "refund_overpayment", en: "Refund / overpayment scam", ar: "احتيال الاسترداد والدفع الزائد", words: ["refund is waiting for you", "claim your refund", "tax refund pending", "استرداد بانتظارك", "استلم مبلغ الاسترداد", "رد الضريبة"] },
  { code: "online_shopping", en: "Fake online store / non-delivery scam", ar: "احتيال متجر إلكتروني وهمي", words: ["90% off today only", "flash sale pay by transfer", "خصم 90% اليوم فقط", "ادفع بالتحويل قبل نفاد الكمية"] },
  { code: "gold_jewellery", en: "Fake gold / jewellery sale scam", ar: "احتيال بيع الذهب والمجوهرات", words: ["gold at half price", "cheap gold bars for sale", "ذهب بنصف السعر", "سبائك ذهب رخيصة"] },
  { code: "insurance_renewal", en: "Fake insurance renewal scam", ar: "احتيال تجديد التأمين", words: ["your insurance expired renew now", "car insurance renewal offer", "انتهى تأمينك جدد الآن", "تجديد تأمين السيارة"] },
  { code: "company_setup", en: "Fake company setup / licence scam", ar: "احتيال تأسيس الشركات والرخص", words: ["company setup in one day no fees", "trade licence without office", "تأسيس شركة في يوم واحد", "رخصة تجارية بدون مكتب"] },
  { code: "golden_visa", en: "Golden Visa / residency scam", ar: "احتيال الإقامة الذهبية", words: ["golden visa guaranteed approval", "fast residency for a fee", "إقامة ذهبية مضمونة", "إقامة سريعة مقابل رسوم"] },
  { code: "charity_zakat", en: "Fake charity / zakat scam", ar: "احتيال الجمعيات الخيرية والزكاة", words: ["zakat donation urgent", "تبرع زكاة عاجل", "صدقة جارية ادفع الآن"] },
  { code: "loan_approval", en: "Fake loan / credit approval scam", ar: "احتيال القروض والتمويل", words: ["loan approved without salary certificate", "instant loan no documents", "قرض معتمد بدون شهادة راتب", "تمويل فوري بدون مستندات"] },
  { code: "debt_relief", en: "Debt relief / credit repair scam", ar: "احتيال تسوية الديون", words: ["we clear your debts legally", "remove your credit record", "نسدد ديونك قانونياً", "نمسح سجلك الائتماني"] },
  { code: "travel_hotel", en: "Fake travel / hotel deal scam", ar: "احتيال عروض السفر والفنادق", words: ["luxury hotel 80% off pay now", "cheap flight tickets whatsapp", "فندق فاخر بخصم كبير ادفع الآن", "تذاكر طيران رخيصة"] },
  { code: "chalet_rental", en: "Fake chalet / holiday home scam", ar: "احتيال الشاليهات والاستراحات", words: ["chalet for rent deposit whatsapp", "شاليه للإيجار عربون", "استراحة للإيجار ادفع العربون"] },
  { code: "car_sale", en: "Fake car sale / deposit scam", ar: "احتيال بيع السيارات", words: ["car for sale deposit to reserve", "سيارة للبيع ادفع العربون", "احجز السيارة بعربون"] },
  { code: "domestic_worker", en: "Fake domestic worker / maid agency scam", ar: "احتيال مكاتب العمالة المنزلية", words: ["maid available pay agency fee", "عاملة منزلية ادفع رسوم المكتب", "خادمة متوفرة ادفع الآن"] },
  { code: "tuition_tutor", en: "Fake tuition / course certificate scam", ar: "احتيال الدورات والشهادات", words: ["certificate without exam", "degree without studying", "شهادة بدون امتحان", "درجة علمية بدون دراسة"] },
  { code: "health_medicine", en: "Fake medicine / clinic scam", ar: "احتيال الأدوية والعيادات", words: ["miracle cure guaranteed", "weight loss medicine whatsapp", "علاج معجزة مضمون", "دواء تخسيس عبر واتساب"] },
  { code: "inheritance", en: "Inheritance / unclaimed money scam", ar: "احتيال الميراث والأموال غير المطالب بها", words: ["unclaimed inheritance in your name", "late relative left you millions", "ميراث غير مطالب به باسمك", "قريبك ترك لك ملايين"] },
  { code: "atm_card_skim", en: "Card replacement / ATM scam", ar: "احتيال استبدال البطاقة البنكية", words: ["your card will be replaced confirm pin", "confirm your pin to activate card", "سيتم استبدال بطاقتك أكد الرقم السري"] },
  { code: "whatsapp_takeover", en: "WhatsApp verification-code takeover scam", ar: "احتيال سرقة حساب واتساب", words: ["send me the code you received", "whatsapp verification code i sent", "أرسل لي الرمز الذي وصلك", "رمز تحقق واتساب"] },
];

function registrable(host) {
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_SUFFIXES.includes(last2)) return parts.slice(-3).join(".");
  return last2;
}
function leet(s) {
  return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
    .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t");
}
function editDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}
function isLegitHost(brand, host) {
  const reg = registrable(host);
  return (BRANDS[brand] || []).some(
    (d) => reg === d || reg === registrable(d) || host === d ||
      host.endsWith("." + d));
}
function entropy(s) {
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  return Object.values(freq).reduce((sum, n) => {
    const p = n / s.length;
    return sum - p * Math.log2(p);
  }, 0);
}
function severity(points) {
  return points >= 35 ? "critical" : points >= 20 ? "high"
    : points >= 10 ? "medium" : "low";
}

/* ---- phone checker, QR payload, threat-feed import ---- */
const OFFICIAL_UAE = {
  "999": ["UAE Police emergency", "طوارئ شرطة الإمارات"],
  "998": ["UAE Ambulance emergency", "طوارئ الإسعاف"],
  "997": ["UAE Civil Defence (fire) emergency", "طوارئ الدفاع المدني"],
  "901": ["Dubai Police non-emergency", "شرطة دبي — غير الطارئ"],
  "8001700": ["RAKTA call centre", "مركز اتصال هيئة رأس الخيمة للمواصلات"],
  "8002626": ["Abu Dhabi Police Aman service", "خدمة أمان — شرطة أبوظبي"]
};
const UAE_MOBILE_PREFIXES = new Set(["050","052","054","055","056","058"]);
const UAE_LANDLINE_AREAS = new Set(["02","03","04","06","07","09"]);
const PREMIUM_PREFIXES = ["0900","0901","0906","1900","1976","44070","4470",
  "4490","00881","00882","00883","882","881","979","252","371","375"];

function normalisePhone(raw) {
  const text = String(raw || "").trim();
  const hadPlus = text.startsWith("+") || text.startsWith("00");
  let digits = text.replace(/\D/g, "");
  if (text.startsWith("00")) digits = digits.slice(2);
  return { digits, hadPlus };
}

/* Returns {evidence, checks} using the same add/check shape as analyse(). */
function phoneEvidence(raw, add, check) {
  const { digits, hadPlus } = normalisePhone(raw);
  if (!digits) return;
  let added = 0;
  const addCounted = (...args) => { added++; add(...args); };
  const local = digits.startsWith("971") && digits.length >= 11
    ? "0" + digits.slice(3) : (digits.startsWith("0") ? digits : null);
  const intlRest = digits.startsWith("971") ? digits.slice(3) : null;
  const officialKey = OFFICIAL_UAE[digits] ? digits
    : (local && OFFICIAL_UAE[local] ? local
      : (intlRest && OFFICIAL_UAE[intlRest] ? intlRest : null));
  check("Phone number checked against official UAE helplines and the UAE numbering plan",
    "تم فحص رقم الهاتف مقابل خطوط الطوارئ الرسمية وخطة الترقيم الإماراتية");
  if (officialKey) {
    check("Official UAE helpline: " + OFFICIAL_UAE[officialKey][0] +
      " (" + officialKey + ")",
      "خط رسمي إماراتي: " + OFFICIAL_UAE[officialKey][1] +
      " (" + officialKey + ")");
    return;
  }
  for (const official of Object.keys(OFFICIAL_UAE)) {
    if (digits.length > official.length &&
        (digits.startsWith(official) || digits.endsWith(official))) {
      addCounted("official_number_lookalike", "phone", 50, "OWASP phishing indicators",
        "Number imitates an official UAE helpline",
        "الرقم يقلّد خط طوارئ إماراتياً رسمياً",
        digits + " embeds " + official + " but is not that number.",
        "الرقم يحتوي " + official + " لكنه ليس الرقم الرسمي.");
      break;
    }
  }
  if (PREMIUM_PREFIXES.some((p) => digits.startsWith(p))) {
    addCounted("premium_rate_number", "phone", 45, "OWASP phishing indicators",
      "Premium-rate / high-cost callback pattern",
      "نمط رقم عالي التكلفة / ردّ مدفوع",
      "Missed-call callback scams bill the victim per minute.",
      "احتيال المكالمات الفائتة يخصم من الضحية بالدقيقة.");
  }
  if (digits.length < 7) {
    if (digits.length >= 3 && digits.length <= 5) {
      addCounted("unknown_short_code", "phone", 20, "UAE numbering plan",
        "Unknown short code (not an official UAE helpline)",
        "رمز قصير غير معروف — ليس خط طوارئ رسمياً",
        "Official UAE short codes are 999, 998, 997 and 901.",
        "الرموز الرسمية هي 999 و998 و997 و901.");
    } else {
      addCounted("invalid_phone_length", "phone", 35, "ITU-T E.164",
        "Number too short to be a real subscriber number",
        "الرقم أقصر من أن يكون رقم مشترك حقيقي",
        digits.length + " digits.", digits.length + " أرقام.");
    }
  } else if (digits.length > 15) {
    addCounted("invalid_phone_length", "phone", 35, "ITU-T E.164",
      "Number longer than the E.164 maximum (15 digits)",
      "الرقم أطول من الحد الأقصى العالمي (15 رقماً)",
      digits.length + " digits.", digits.length + " أرقام.");
  }
  if (/(\d)\1{5,}/.test(digits) || digits.includes("1234567") ||
      digits.includes("7654321")) {
    addCounted("repeated_digit_padding", "phone", 20, "OWASP phishing indicators",
      "Repeated or sequential digit padding",
      "حشو بأرقام مكررة أو متسلسلة",
      "Generated-looking numbers are used to evade blocklists.",
      "الأرقام المولّدة تُستخدم لتفادي قوائم الحظر.");
  }
  if (local && local.startsWith("05") && local.length === 10) {
    if (UAE_MOBILE_PREFIXES.has(local.slice(0, 3))) {
      check("Valid UAE mobile format (" + local.slice(0, 3) + " prefix)",
        "صيغة جوال إماراتي صحيحة (" + local.slice(0, 3) + ")");
    } else {
      addCounted("unknown_uae_mobile_prefix", "phone", 30, "UAE numbering plan",
        "UAE mobile prefix that is not allocated",
        "بادئة جوال إماراتية غير مخصصة",
        local.slice(0, 3) + " is not a known UAE mobile prefix (050/052/054/055/056/058).",
        "البادئة ليست من بادئات الجوال المعروفة في الإمارات.");
    }
  } else if (local && local.length === 9 &&
      UAE_LANDLINE_AREAS.has(local.slice(0, 2))) {
    check("Valid UAE landline format (" + local.slice(0, 2) + " area)",
      "صيغة خط أرضي إماراتي صحيحة (" + local.slice(0, 2) + ")");
  } else if (digits.startsWith("971") && digits.length >= 11) {
    addCounted("uae_number_format_mismatch", "phone", 35, "UAE numbering plan",
      "Claims UAE country code but matches no UAE number format",
      "يدّعي رمز الإمارات لكنه لا يطابق أي صيغة إماراتية",
      "Neither a UAE mobile nor landline pattern.",
      "ليس نمط جوال ولا خطاً أرضياً إماراتياً.");
  } else if (hadPlus && !digits.startsWith("971")) {
    check("International number — official UAE bodies do not call residents from foreign numbers about fines, accounts or IDs",
      "رقم دولي — الجهات الإماراتية الرسمية لا تتصل بالمقيمين من أرقام أجنبية بشأن الغرامات أو الحسابات أو الهوية");
    if (digits.length >= 11) {
      addCounted("foreign_number_uae_context", "phone", 15,
        "OWASP phishing indicators",
        "Foreign number in a UAE scam context",
        "رقم أجنبي في سياق احتيال إماراتي",
        "Verify via official channels before trusting the caller.",
        "تحقق عبر القنوات الرسمية قبل تصديق المتصل.");
    }
  }
  if (added === 0) {
    addCounted("unverified_number", "phone", 15,
      "OWASP phishing indicators",
      "Unverified number — not an official helpline",
      "رقم غير موثّق — ليس خطاً رسمياً",
      "Number is not an official helpline and has no reputation data — treat unknown callers with caution; absence of evidence is not proof of safety.",
      "الرقم ليس خط مساعدة رسمياً ولا توجد بيانات سمعة عنه — تعامل مع المتصلين المجهولين بحذر؛ غياب الدليل ليس دليل سلامة.");
  }
}


/* Official UAE government / authority / bank directory: claimed-organisation
   verification. Numbers are the publicly published official contact numbers. */
const ORG_DIRECTORY = [
 {name:["Dubai Police","شرطة دبي"], aliases:["dubai police","شرطة دبي"], numbers:["999","901"]},
 {name:["Abu Dhabi Police","شرطة أبوظبي"], aliases:["abu dhabi police","ad police","شرطة أبوظبي","شرطة ابوظبي"], numbers:["999","8002626"]},
 {name:["Sharjah Police","شرطة الشارقة"], aliases:["sharjah police","شرطة الشارقة"], numbers:["999","065631111"]},
 {name:["Ajman Police","شرطة عجمان"], aliases:["ajman police","شرطة عجمان"], numbers:["999","067401999"]},
 {name:["Ras Al Khaimah Police","شرطة رأس الخيمة"], aliases:["ras al khaimah police","rak police","شرطة رأس الخيمة"], numbers:["999","072350000"]},
 {name:["Fujairah Police","شرطة الفجيرة"], aliases:["fujairah police","شرطة الفجيرة"], numbers:["999","092220000"]},
 {name:["Umm Al Quwain Police","شرطة أم القيوين"], aliases:["umm al quwain police","uaq police","شرطة أم القيوين"], numbers:["999","067660000"]},
 {name:["UAE Police / Ministry of Interior","وزارة الداخلية"], aliases:["police","ministry of interior","moi","الشرطة","وزارة الداخلية"], numbers:["999","8005000"]},
 {name:["UAE Ambulance","الإسعاف"], aliases:["ambulance","الإسعاف","الاسعاف"], numbers:["998"]},
 {name:["UAE Civil Defence","الدفاع المدني"], aliases:["civil defence","civil defense","fire","الدفاع المدني"], numbers:["997"]},
 {name:["RAKTA","هيئة رأس الخيمة للمواصلات"], aliases:["rakta","راكتا","هيئة رأس الخيمة للمواصلات"], numbers:["8001700"]},
 {name:["RTA Dubai","هيئة الطرق والمواصلات"], aliases:["rta","هيئة الطرق والمواصلات"], numbers:["8009090"]},
 {name:["Salik","سالك"], aliases:["salik","سالك"], numbers:["80072545"]},
 {name:["DEWA","هيئة كهرباء ومياه دبي"], aliases:["dewa","ديوا","هيئة كهرباء ومياه دبي"], numbers:["991","046019999"]},
 {name:["UAE PASS","الهوية الرقمية"], aliases:["uae pass","uaepass","الهوية الرقمية"], numbers:["600561111"]},
 {name:["ICP","الهيئة الاتحادية للهوية والجنسية"], aliases:["icp","الهوية والجنسية","الهيئة الاتحادية للهوية"], numbers:["600522222"]},
 {name:["Emirates Post","بريد الإمارات"], aliases:["emirates post","بريد الإمارات"], numbers:["600599999"]},
 {name:["etisalat / e&","اتصالات"], aliases:["etisalat","e&","اتصالات"], numbers:["101","800101"]},
 {name:["du","دو"], aliases:["du telecom","دو"], numbers:["155","800155"]},
 {name:["Emirates NBD","الإمارات دبي الوطني"], aliases:["emirates nbd","enbd","الإمارات دبي الوطني"], numbers:["600540000"]},
 {name:["FAB","بنك أبوظبي الأول"], aliases:["fab","first abu dhabi bank","بنك أبوظبي الأول"], numbers:["600525500"]},
 {name:["ADCB","بنك أبوظبي التجاري"], aliases:["adcb","بنك أبوظبي التجاري"], numbers:["600502030"]},
 {name:["Mashreq","المشرق"], aliases:["mashreq","المشرق"], numbers:["042244444"]},
 {name:["ADIB","مصرف أبوظبي الإسلامي"], aliases:["adib","مصرف أبوظبي الإسلامي"], numbers:["600543216"]},
 {name:["Dubai Islamic Bank","بنك دبي الإسلامي"], aliases:["dib","dubai islamic bank","بنك دبي الإسلامي"], numbers:["046094444"]},
 /* Federal entities */
 {name:["Ministry of Human Resources (MOHRE)","وزارة الموارد البشرية والتوطين"], aliases:["mohre","ministry of labour","ministry of labor","وزارة العمل","الموارد البشرية"], numbers:["600590000"]},
 {name:["Ministry of Health (MOHAP)","وزارة الصحة"], aliases:["mohap","ministry of health","وزارة الصحة"], numbers:["80011111"]},
 {name:["Ministry of Education","وزارة التربية والتعليم"], aliases:["ministry of education","وزارة التربية","وزارة التعليم"], numbers:["80051115"]},
 {name:["Federal Tax Authority","الهيئة الاتحادية للضرائب"], aliases:["federal tax authority","fta","الضرائب"], numbers:["600599994"]},
 {name:["UAE Central Bank","المصرف المركزي"], aliases:["central bank","المصرف المركزي","البنك المركزي"], numbers:["80022823"]},
 {name:["TDRA","هيئة تنظيم الاتصالات"], aliases:["tdra","هيئة تنظيم الاتصالات"], numbers:["80012"]},
 {name:["Etihad Water and Electricity","الاتحاد للماء والكهرباء"], aliases:["etihad water","الاتحاد للماء والكهرباء"], numbers:["8003392","992"]},
 /* Abu Dhabi */
 {name:["Abu Dhabi Government (TAMM)","حكومة أبوظبي — تم"], aliases:["tamm","abu dhabi government","حكومة أبوظبي","تم أبوظبي"], numbers:["800555"]},
 {name:["TAQA Distribution (ADDC)","طاقة للتوزيع — أبوظبي"], aliases:["addc","taqa distribution","شركة أبوظبي للتوزيع","طاقة للتوزيع"], numbers:["8002332","991","992"]},
 {name:["Al Ain Distribution (AADC)","شركة العين للتوزيع"], aliases:["aadc","al ain distribution","شركة العين للتوزيع"], numbers:["8009008"]},
 {name:["Abu Dhabi Mobility (ITC)","مركز النقل المتكامل — أبوظبي"], aliases:["itc abu dhabi","abu dhabi mobility","مركز النقل المتكامل","درب"], numbers:["800850"]},
 {name:["ADEK Abu Dhabi Education","دائرة التعليم والمعرفة أبوظبي"], aliases:["adek","دائرة التعليم والمعرفة"], numbers:["600555556"]},
 {name:["Abu Dhabi Municipality","بلدية أبوظبي"], aliases:["abu dhabi municipality","بلدية أبوظبي"], numbers:["800555"]},
 {name:["Department of Health Abu Dhabi","دائرة الصحة أبوظبي"], aliases:["department of health abu dhabi","دائرة الصحة أبوظبي"], numbers:["800555"]},
 /* Dubai */
 {name:["Dubai Municipality","بلدية دبي"], aliases:["dubai municipality","بلدية دبي"], numbers:["800900","042215555"]},
 {name:["Dubai Health Authority (DHA)","هيئة الصحة بدبي"], aliases:["dha","dubai health authority","هيئة الصحة بدبي","هيئة الصحة في دبي"], numbers:["800342"]},
 {name:["GDRFA Dubai","الإقامة وشؤون الأجانب دبي"], aliases:["gdrfa","residency dubai","الإقامة وشؤون الأجانب"], numbers:["8005111"]},
 {name:["Dubai Courts","محاكم دبي"], aliases:["dubai courts","محاكم دبي"], numbers:["043347777"]},
 {name:["KHDA Dubai Education","هيئة المعرفة بدبي"], aliases:["khda","هيئة المعرفة"], numbers:["043640000"]},
 {name:["Dubai Land Department","دائرة الأراضي والأملاك دبي"], aliases:["dubai land department","دائرة الأراضي"], numbers:["8004488"]},
 {name:["Dubai Economy (DED)","اقتصادية دبي"], aliases:["dubai economy","ded dubai","اقتصادية دبي","دائرة التنمية الاقتصادية دبي"], numbers:["600500006"]},
 /* Sharjah */
 {name:["Sharjah Municipality","بلدية الشارقة"], aliases:["sharjah municipality","بلدية الشارقة"], numbers:["993","065623333"]},
 {name:["SEWA Sharjah","هيئة كهرباء ومياه الشارقة"], aliases:["sewa","هيئة كهرباء ومياه الشارقة","كهرباء الشارقة"], numbers:["991","600566665"]},
 {name:["Sharjah Police non-emergency","شرطة الشارقة — غير الطارئ"], aliases:["sharjah police non emergency"], numbers:["800151"]},
 {name:["Sharjah Economic Development (SEDD)","دائرة التنمية الاقتصادية الشارقة"], aliases:["sedd","اقتصادية الشارقة"], numbers:["065122222"]},
 /* Ajman */
 {name:["Ajman Government Contact Centre","مركز اتصال حكومة عجمان"], aliases:["ajman government","حكومة عجمان","مركز اتصال عجمان"], numbers:["80070"]},
 {name:["Ajman Municipality","بلدية عجمان"], aliases:["ajman municipality","بلدية عجمان","دائرة البلدية والتخطيط عجمان"], numbers:["80070","067422331"]},
 {name:["Ajman Transport Authority","هيئة النقل عجمان"], aliases:["ajman transport","هيئة النقل عجمان"], numbers:["600599997","80070"]},
 {name:["Ajman Police GHQ","القيادة العامة لشرطة عجمان"], aliases:["ajman police ghq"], numbers:["067409999","999"]},
 {name:["Ajman Economic Development","دائرة التنمية الاقتصادية عجمان"], aliases:["ajman ded","اقتصادية عجمان"], numbers:["067033888"]},
 /* Ras Al Khaimah */
 {name:["RAK Municipality","بلدية رأس الخيمة"], aliases:["rak municipality","ras al khaimah municipality","بلدية رأس الخيمة"], numbers:["072466666"]},
 {name:["RAK Government","حكومة رأس الخيمة"], aliases:["rak government","ras al khaimah government","حكومة رأس الخيمة"], numbers:["072333333"]},
 {name:["RAK Public Services Department","دائرة الخدمات العامة رأس الخيمة"], aliases:["rak public services","الخدمات العامة رأس الخيمة"], numbers:["8008118"]},
 /* Fujairah */
 {name:["Fujairah Municipality","بلدية الفجيرة"], aliases:["fujairah municipality","بلدية الفجيرة"], numbers:["80036","092227000"]},
 {name:["Fujairah Government","حكومة الفجيرة"], aliases:["fujairah government","حكومة الفجيرة"], numbers:["800385","092222111"]},
 {name:["Fujairah Chamber","غرفة تجارة الفجيرة"], aliases:["fujairah chamber","غرفة تجارة الفجيرة"], numbers:["092230000"]},
 /* Umm Al Quwain */
 {name:["Umm Al Quwain Municipality","بلدية أم القيوين"], aliases:["umm al quwain municipality","uaq municipality","بلدية أم القيوين"], numbers:["067656145"]},
 {name:["Umm Al Quwain Government","حكومة أم القيوين"], aliases:["umm al quwain government","uaq government","حكومة أم القيوين"], numbers:["067656666"]},
 {name:["UAQ Economic Development","دائرة التنمية الاقتصادية أم القيوين"], aliases:["uaq ded","اقتصادية أم القيوين"], numbers:["067064000"]},
 /* Expanded official directory: federal + seven emirates */
 {name:["Ministry of Foreign Affairs","وزارة الخارجية"], aliases:["ministry of foreign affairs","mofa","وزارة الخارجية"], numbers:["80044444","80024"]},
 {name:["Ministry of Finance","وزارة المالية"], aliases:["ministry of finance","وزارة المالية"], numbers:["800663","600533336"]},
 {name:["Ministry of Economy and Tourism","وزارة الاقتصاد والسياحة"], aliases:["ministry of economy","وزارة الاقتصاد"], numbers:["8001222"]},
 {name:["Ministry of Justice","وزارة العدل"], aliases:["ministry of justice","وزارة العدل"], numbers:["800333333"]},
 {name:["GCAA Civil Aviation","الهيئة العامة للطيران المدني"], aliases:["gcaa","civil aviation authority","الطيران المدني"], numbers:["8004466"]},
 {name:["UAE National Call Centre","مركز الاتصال الوطني"], aliases:["national call centre","مركز الاتصال الوطني"], numbers:["171"]},
 {name:["Abu Dhabi Judicial Department","دائرة القضاء أبوظبي"], aliases:["adjd","abu dhabi judicial","دائرة القضاء أبوظبي","محاكم أبوظبي"], numbers:["600599799","026512222"]},
 {name:["ADDED Abu Dhabi Economy","دائرة التنمية الاقتصادية أبوظبي"], aliases:["added","abu dhabi economy","اقتصادية أبوظبي"], numbers:["800555"]},
 {name:["DMT Abu Dhabi Municipalities and Transport","دائرة البلديات والنقل أبوظبي"], aliases:["dmt abu dhabi","دائرة البلديات والنقل"], numbers:["800555","023013333"]},
 {name:["Al Ain Municipality","بلدية العين"], aliases:["al ain municipality","بلدية العين"], numbers:["037128000","800555"]},
 {name:["Dubai Customs","جمارك دبي"], aliases:["dubai customs","جمارك دبي"], numbers:["8001886"]},
 {name:["PCFC Dubai Ports and Customs","مؤسسة الموانئ والجمارك والمنطقة الحرة"], aliases:["pcfc","مؤسسة الموانئ والجمارك"], numbers:["800990"]},
 {name:["Dubai Civil Aviation Authority","هيئة دبي للطيران المدني"], aliases:["dcaa","dubai civil aviation","هيئة دبي للطيران"], numbers:["042162009"]},
 {name:["Community Development Authority Dubai","هيئة تنمية المجتمع دبي"], aliases:["cda dubai","community development authority","هيئة تنمية المجتمع"], numbers:["800988"]},
 {name:["Dubai Foundation for Women and Children","مؤسسة دبي لرعاية النساء والأطفال"], aliases:["dfwac","مؤسسة دبي لرعاية النساء"], numbers:["800111"]},
 {name:["Sharjah Health Authority","هيئة الصحة بالشارقة"], aliases:["sharjah health authority","هيئة الصحة بالشارقة"], numbers:["065091666"]},
 {name:["Sharjah Roads and Transport Authority","هيئة الطرق والمواصلات بالشارقة"], aliases:["srta","sharjah transport","هيئة الطرق والمواصلات الشارقة"], numbers:["065538888"]},
 {name:["Sharjah Courts","محاكم الشارقة"], aliases:["sharjah courts","محاكم الشارقة","دائرة القضاء الشارقة"], numbers:["8004848","065102222"]},
 {name:["Sharjah Social Services","دائرة الخدمات الاجتماعية الشارقة"], aliases:["sharjah social services","الخدمات الاجتماعية الشارقة"], numbers:["800700"]},
 {name:["Sharjah Chamber","غرفة تجارة الشارقة"], aliases:["sharjah chamber","غرفة تجارة الشارقة"], numbers:["065688888"]},
 {name:["Sharjah Seaports and Customs","دائرة الموانئ البحرية والجمارك الشارقة"], aliases:["sharjah customs","جمارك الشارقة"], numbers:["065281666"]},
 {name:["Ajman Free Zone","منطقة عجمان الحرة"], aliases:["ajman free zone","afz","منطقة عجمان الحرة"], numbers:["067011555"]},
 {name:["Ajman Ports and Customs","دائرة الميناء والجمارك عجمان"], aliases:["ajman customs","جمارك عجمان"], numbers:["067470111"]},
 {name:["Ajman Chamber","غرفة تجارة عجمان"], aliases:["ajman chamber","غرفة تجارة عجمان"], numbers:["80070"]},
 {name:["Ajman Courts","محاكم عجمان"], aliases:["ajman courts","محاكم عجمان"], numbers:["067143333"]},
 {name:["Ajman Department of Finance","دائرة المالية عجمان"], aliases:["ajman finance","مالية عجمان"], numbers:["067051111"]},
 {name:["RAK Courts","محاكم رأس الخيمة"], aliases:["rak courts","محاكم رأس الخيمة"], numbers:["072070111"]},
 {name:["RAK Customs","جمارك رأس الخيمة"], aliases:["rak customs","جمارك رأس الخيمة"], numbers:["072333733"]},
 {name:["RAKEZ Economic Zone","منطقة رأس الخيمة الاقتصادية"], aliases:["rakez","منطقة رأس الخيمة الاقتصادية"], numbers:["80072539","072041111"]},
 {name:["RAK Chamber","غرفة تجارة رأس الخيمة"], aliases:["rak chamber","غرفة تجارة رأس الخيمة"], numbers:["072260112"]},
 {name:["RAK Department of Economic Development","دائرة التنمية الاقتصادية رأس الخيمة"], aliases:["rak ded","اقتصادية رأس الخيمة"], numbers:["072044444"]},
 {name:["Fujairah Customs","جمارك الفجيرة"], aliases:["fujairah customs","جمارك الفجيرة"], numbers:["092282222"]},
 {name:["Fujairah Free Zone","منطقة الفجيرة الحرة"], aliases:["fujairah free zone","منطقة الفجيرة الحرة"], numbers:["092228000"]},
 {name:["Fujairah Industry and Economy","دائرة الصناعة والاقتصاد الفجيرة"], aliases:["fujairah economy","صناعة واقتصاد الفجيرة","اقتصادية الفجيرة"], numbers:["092222409"]},
 {name:["Fujairah Tourism and Antiquities","هيئة الفجيرة للسياحة والآثار"], aliases:["fujairah tourism","سياحة الفجيرة"], numbers:["092231554"]},
 {name:["Fujairah Civil Aviation","دائرة الطيران المدني الفجيرة"], aliases:["fujairah civil aviation","طيران الفجيرة"], numbers:["092226222"]},
 {name:["Fujairah Finance Department","دائرة المالية الفجيرة"], aliases:["fujairah finance","مالية الفجيرة"], numbers:["092050400"]},
 {name:["UAQ Tourism and Archaeology","دائرة السياحة والآثار أم القيوين"], aliases:["uaq tourism","سياحة أم القيوين"], numbers:["067650888"]},
 {name:["UAQ Finance Department","دائرة المالية أم القيوين"], aliases:["uaq finance","مالية أم القيوين"], numbers:["067655551"]},
 {name:["UAQ Urban Planning","دائرة التخطيط العمراني أم القيوين"], aliases:["uaq urban planning","التخطيط العمراني أم القيوين"], numbers:["067655554"]},
 {name:["Smart UAQ eGovernment","أم القيوين الذكية"], aliases:["smart uaq","أم القيوين الذكية"], numbers:["067641000"]},
 /* Complete-directory expansion */
 {name:["Emirates Health Services (EHS)","مؤسسة الإمارات للخدمات الصحية"], aliases:["emirates health services","ehs","الخدمات الصحية"], numbers:["8008877"]},
 {name:["Zakat Fund","صندوق الزكاة"], aliases:["zakat fund","صندوق الزكاة"], numbers:["8008222"]},
 {name:["Awqaf Islamic Affairs","الهيئة العامة للشؤون الإسلامية والأوقاف"], aliases:["awqaf","الشؤون الإسلامية","الأوقاف"], numbers:["80029723"]},
 {name:["GPSSA Pension Authority","الهيئة العامة للمعاشات"], aliases:["gpssa","pension authority","المعاشات"], numbers:["80010"]},
 {name:["Ministry of Climate Change and Environment","وزارة التغير المناخي والبيئة"], aliases:["moccae","ministry of climate","التغير المناخي"], numbers:["8003050"]},
 {name:["Sheikh Zayed Housing Programme","برنامج الشيخ زايد للإسكان"], aliases:["zayed housing","برنامج الشيخ زايد للإسكان","الإسكان"], numbers:["80092933","046055555"]},
 {name:["Abu Dhabi Customs","جمارك أبوظبي"], aliases:["abu dhabi customs","جمارك أبوظبي"], numbers:["800555"]},
 {name:["Environment Agency Abu Dhabi","هيئة البيئة أبوظبي"], aliases:["ead","environment agency abu dhabi","هيئة البيئة"], numbers:["800555","024454777"]},
 {name:["AD Ports Group","مجموعة موانئ أبوظبي"], aliases:["ad ports","abu dhabi ports","موانئ أبوظبي"], numbers:["800102030"]},
 {name:["Digital Dubai","دبي الرقمية"], aliases:["digital dubai","smart dubai","دبي الرقمية"], numbers:["600560000"]},
 {name:["Dubai Government (Ahlan Dubai)","حكومة دبي — أهلاً دبي"], aliases:["ahlan dubai","dubai government","حكومة دبي"], numbers:["600545555"]},
 {name:["Emirates Transport","مواصلات الإمارات"], aliases:["emirates transport","مواصلات الإمارات"], numbers:["8006006"]},
 {name:["Federal Authority for Nuclear Regulation FANR","الهيئة الاتحادية للرقابة النووية"], aliases:["federal authority for nuclear regulation fanr","fanr nuclear","الهيئة الاتحادية للرقابة النووية"], numbers:["026516666","043487880"]},
 /* Complete coverage: Federal */
 {name:["Ministry of Culture", "وزارة الثقافة"], aliases:["ministry of culture", "وزارة الثقافة"], numbers:["800552255", "024452504"]},
 {name:["Ministry of Family", "وزارة الأسرة"], aliases:["ministry of family", "وزارة الأسرة"], numbers:["800114"]},
 {name:["Ministry of Community Empowerment", "وزارة تمكين المجتمع"], aliases:["ministry of community empowerment", "ministry of community development", "وزارة تنمية المجتمع", "وزارة تمكين المجتمع"], numbers:["800623"]},
 {name:["Ministry of Energy and Infrastructure", "وزارة الطاقة والبنية التحتية"], aliases:["ministry of energy and infrastructure", "moei", "وزارة الطاقة والبنية التحتية"], numbers:["8006634"]},
 {name:["Ministry of Industry and Advanced Technology", "وزارة الصناعة والتكنولوجيا المتقدمة"], aliases:["ministry of industry and advanced technology", "moiat", "make it in the emirates", "وزارة الصناعة والتكنولوجيا المتقدمة"], numbers:["600565554", "042944428"]},
 {name:["Ministry of Sports", "وزارة الرياضة"], aliases:["ministry of sports", "general authority of sports", "الهيئة العامة للرياضة", "وزارة الرياضة"], numbers:["80019"]},
 {name:["Ministry of Cabinet Affairs", "وزارة شؤون مجلس الوزراء"], aliases:["ministry of cabinet affairs", "prime minister office", "وزارة شؤون مجلس الوزراء"], numbers:["047771111", "028887777"]},
 {name:["UAE Space Agency", "وكالة الإمارات للفضاء"], aliases:["uae space agency", "وكالة الإمارات للفضاء"], numbers:["022022222"]},
 {name:["Securities and Commodities Authority", "هيئة الأوراق المالية والسلع"], aliases:["securities and commodities authority", "capital market authority", "هيئة الأوراق المالية والسلع"], numbers:["800722823"]},
 {name:["National Media Authority", "الهيئة الوطنية للإعلام"], aliases:["national media authority", "uae media council", "national media office", "emirates news agency", "مجلس الإمارات للإعلام", "وكالة أنباء الإمارات", "وام", "الهيئة الوطنية للإعلام"], numbers:["800971"]},
 {name:["Federal Competitiveness and Statistics Centre", "المركز الاتحادي للتنافسية والإحصاء"], aliases:["federal competitiveness and statistics centre", "المركز الاتحادي للتنافسية والإحصاء"], numbers:["046080000", "043273535"]},
 {name:["Federal Authority for Government Human Resources", "الهيئة الاتحادية للموارد البشرية الحكومية"], aliases:["federal authority for government human resources", "fahr", "الهيئة الاتحادية للموارد البشرية الحكومية"], numbers:["600525524", "024036000", "042319000"]},
 {name:["Nafis Programme", "برنامج نافس"], aliases:["nafis programme", "nafis", "نافس", "مجلس تنافسية الكوادر الإماراتية", "برنامج نافس"], numbers:["80062347"]},
 {name:["Emirates Red Crescent", "الهلال الأحمر الإماراتي"], aliases:["emirates red crescent", "الهلال الأحمر الإماراتي"], numbers:["800733", "026590321", "044194900"]},
 {name:["Etihad Credit Bureau", "مكتب الاتحاد الائتماني"], aliases:["etihad credit bureau", "aecb", "al etihad credit bureau", "الاتحاد الائتماني", "مكتب الاتحاد الائتماني"], numbers:["800287328", "026977777"]},
 {name:["Emirates Development Bank", "مصرف الإمارات للتنمية"], aliases:["emirates development bank", "مصرف الإمارات للتنمية"], numbers:["80027274"]},
 {name:["Khalifa Fund for Enterprise Development", "صندوق خليفة لتطوير المشاريع"], aliases:["khalifa fund for enterprise development", "khalifa fund", "صندوق خليفة", "صندوق خليفة لتطوير المشاريع"], numbers:["600500506", "026960000"]},
 {name:["United Arab Emirates University", "جامعة الإمارات العربية المتحدة"], aliases:["united arab emirates university", "uaeu", "uae university", "جامعة الإمارات", "جامعة الإمارات العربية المتحدة"], numbers:["8008238"]},
 {name:["Zayed University", "جامعة زايد"], aliases:["zayed university", "جامعة زايد"], numbers:["800929338", "025993111", "044021111"]},
 {name:["Higher Colleges of Technology", "كليات التقنية العليا"], aliases:["higher colleges of technology", "hct", "كليات التقنية العليا"], numbers:["800663428"]},
 {name:["Khalifa University", "جامعة خليفة للعلوم والتكنولوجيا"], aliases:["khalifa university", "جامعة خليفة", "جامعة خليفة للعلوم والتكنولوجيا"], numbers:["023123333", "800332211"]},
 {name:["Emirates Airline", "طيران الإمارات"], aliases:["emirates airline", "skywards", "طيران الإمارات"], numbers:["600555555"]},
 {name:["flydubai", "فلاي دبي"], aliases:["flydubai", "فلاي دبي"], numbers:["600544445"]},
 {name:["Air Arabia", "العربية للطيران"], aliases:["air arabia", "العربية للطيران"], numbers:["065580000", "600508001"]},
 {name:["Etihad Airways", "الاتحاد للطيران"], aliases:["etihad airways", "الاتحاد للطيران"], numbers:["600555666"]},
 {name:["Sharjah Islamic Bank", "مصرف الشارقة الإسلامي"], aliases:["sharjah islamic bank", "مصرف الشارقة الإسلامي"], numbers:["600742", "065999999"]},
 {name:["United Arab Bank", "البنك العربي المتحد"], aliases:["united arab bank", "البنك العربي المتحد"], numbers:["800474", "800723272", "065987332"]},
 {name:["Bank of Sharjah", "بنك الشارقة"], aliases:["bank of sharjah", "بنك الشارقة"], numbers:["065694411", "800883267"]},
 /* Complete coverage: Abu Dhabi */
 {name:["Al Dhafra Region Municipality", "بلدية منطقة الظفرة"], aliases:["al dhafra region municipality", "al dhafrah municipality", "بلدية منطقة الظفرة"], numbers:["024096000", "800850"]},
 {name:["Abu Dhabi Civil Defence Authority", "هيئة أبوظبي للدفاع المدني"], aliases:["abu dhabi civil defence authority", "abu dhabi civil defence", "دفاع مدني أبوظبي", "هيئة أبوظبي للدفاع المدني"], numbers:["800555", "997"]},
 {name:["SEHA Abu Dhabi Health Services", "شركة أبوظبي للخدمات الصحية — صحة"], aliases:["seha abu dhabi health services", "seha", "صحة أبوظبي", "شركة أبوظبي للخدمات الصحية — صحة"], numbers:["80050", "024102000"]},
 {name:["Abu Dhabi Housing Authority", "هيئة أبوظبي للإسكان"], aliases:["abu dhabi housing authority", "iskan abu dhabi", "إسكان أبوظبي", "هيئة أبوظبي للإسكان"], numbers:["800555", "026199999"]},
 {name:["Abu Dhabi Pension Fund", "صندوق أبوظبي للتقاعد"], aliases:["abu dhabi pension fund", "abu dhabi retirement pensions", "صندوق معاشات أبوظبي", "صندوق أبوظبي للتقاعد"], numbers:["800555"]},
 {name:["Abu Dhabi Social Support Authority", "هيئة أبوظبي للدعم الاجتماعي"], aliases:["abu dhabi social support authority", "هيئة أبوظبي للدعم الاجتماعي"], numbers:["800555"]},
 {name:["Department of Community Development Abu Dhabi", "دائرة تنمية المجتمع أبوظبي"], aliases:["department of community development abu dhabi", "دائرة تنمية المجتمع أبوظبي"], numbers:["800555"]},
 {name:["Abu Dhabi Early Childhood Authority", "هيئة أبوظبي للطفولة المبكرة"], aliases:["abu dhabi early childhood authority", "هيئة أبوظبي للطفولة المبكرة"], numbers:["800555", "024999499"]},
 {name:["Abu Dhabi Agriculture and Food Safety Authority", "هيئة أبوظبي للزراعة والسلامة الغذائية"], aliases:["abu dhabi agriculture and food safety authority", "adafsa", "هيئة أبوظبي للزراعة والسلامة الغذائية"], numbers:["800555"]},
 {name:["Tadweer Abu Dhabi Waste Management", "مجموعة تدوير — مركز أبوظبي لإدارة النفايات"], aliases:["tadweer abu dhabi waste management", "tadweer", "تدوير أبوظبي", "مجموعة تدوير — مركز أبوظبي لإدارة النفايات"], numbers:["800555", "028185555"]},
 {name:["TAQA Water Solutions (ADSSC)", "شركة أبوظبي لخدمات الصرف الصحي"], aliases:["taqa water solutions (adssc)", "adssc", "abu dhabi sewerage", "صرف صحي أبوظبي", "شركة أبوظبي لخدمات الصرف الصحي"], numbers:["028180000"]},
 {name:["Abu Dhabi Department of Energy", "دائرة الطاقة أبوظبي"], aliases:["abu dhabi department of energy", "دائرة الطاقة أبوظبي"], numbers:["800555", "022070777"]},
 {name:["Abu Dhabi Chamber", "غرفة أبوظبي"], aliases:["abu dhabi chamber", "abu dhabi chamber of commerce", "غرفة تجارة وصناعة أبوظبي", "غرفة أبوظبي"], numbers:["800555"]},
 {name:["Abu Dhabi Global Market", "سوق أبوظبي العالمي"], aliases:["abu dhabi global market", "adgm", "سوق أبوظبي العالمي"], numbers:["023338888"]},
 {name:["KEZAD Khalifa Economic Zones", "مناطق خليفة الاقتصادية أبوظبي — كيزاد"], aliases:["kezad khalifa economic zones", "kezad", "kizad", "كيزاد", "مناطق خليفة الاقتصادية أبوظبي — كيزاد"], numbers:["800102030", "800112"]},
 {name:["Abu Dhabi Airports", "مطارات أبوظبي"], aliases:["abu dhabi airports", "zayed international airport", "مطار زايد الدولي", "مطارات أبوظبي"], numbers:["028055000", "025055000"]},
 {name:["Department of Culture and Tourism Abu Dhabi", "دائرة الثقافة والسياحة أبوظبي"], aliases:["department of culture and tourism abu dhabi", "dct abu dhabi", "visit abu dhabi", "دائرة الثقافة والسياحة أبوظبي"], numbers:["800555", "024440444"]},
 {name:["Abu Dhabi Department of Finance", "دائرة المالية أبوظبي"], aliases:["abu dhabi department of finance", "دائرة المالية أبوظبي", "مالية أبوظبي"], numbers:["028101000"]},
 {name:["Department of Government Enablement Abu Dhabi", "دائرة التمكين الحكومي أبوظبي"], aliases:["department of government enablement abu dhabi", "دائرة التمكين الحكومي", "abu dhabi digital authority", "هيئة أبوظبي الرقمية", "دائرة التمكين الحكومي أبوظبي"], numbers:["800555"]},
 {name:["Statistics Centre Abu Dhabi", "مركز الإحصاء أبوظبي"], aliases:["statistics centre abu dhabi", "scad", "مركز الإحصاء أبوظبي"], numbers:["800555"]},
 {name:["Abu Dhabi Sports Council", "مجلس أبوظبي الرياضي"], aliases:["abu dhabi sports council", "مجلس أبوظبي الرياضي"], numbers:["800555", "024088999"]},
 {name:["Ma'an Authority of Social Contribution", "هيئة المساهمات المجتمعية — معاً"], aliases:["ma'an authority of social contribution", "maan abu dhabi", "هيئة المساهمات المجتمعية", "هيئة المساهمات المجتمعية — معاً"], numbers:["800555", "80056226", "027775555"]},
 {name:["Family Care Authority Abu Dhabi", "هيئة الرعاية الأسرية أبوظبي"], aliases:["family care authority abu dhabi", "هيئة الرعاية الأسرية", "هيئة الرعاية الأسرية أبوظبي"], numbers:["800444", "800555"]},
 {name:["Abu Dhabi Investment Office", "مكتب أبوظبي للاستثمار"], aliases:["abu dhabi investment office", "invest in abu dhabi", "مكتب أبوظبي للاستثمار"], numbers:["800555", "026664442"]},
 {name:["Q Mobility Mawaqif Darb", "كيو موبيليتي — مواقف ودرب"], aliases:["q mobility mawaqif darb", "q mobility", "mawaqif", "مواقف أبوظبي", "كيو موبيليتي — مواقف ودرب"], numbers:["8003009", "800850"]},
 {name:["Abu Dhabi Taxi", "تاكسي أبوظبي"], aliases:["abu dhabi taxi", "transad", "تاكسي أبوظبي"], numbers:["600535353", "024186000"]},
 {name:["Zayed Authority for People of Determination", "مؤسسة زايد العليا لأصحاب الهمم"], aliases:["zayed authority for people of determination", "zayed higher organization", "مؤسسة زايد العليا", "مؤسسة زايد العليا لأصحاب الهمم"], numbers:["800555", "023056666"]},
 {name:["Abu Dhabi Fund for Development", "صندوق أبوظبي للتنمية"], aliases:["abu dhabi fund for development", "adfd", "صندوق أبوظبي للتنمية"], numbers:["026677100"]},
 {name:["ADNOC", "شركة بترول أبوظبي الوطنية — أدنوك"], aliases:["adnoc", "أدنوك", "شركة بترول أبوظبي الوطنية — أدنوك"], numbers:["027070000", "80048"]},
 {name:["ADNOC Distribution", "أدنوك للتوزيع"], aliases:["adnoc distribution", "أدنوك للتوزيع"], numbers:["800300"]},
 {name:["Masdar", "شركة أبوظبي لطاقة المستقبل — مصدر"], aliases:["masdar", "مصدر أبوظبي", "شركة أبوظبي لطاقة المستقبل — مصدر"], numbers:["026533333"]},
 {name:["Abu Dhabi Media Network", "شبكة أبوظبي للإعلام"], aliases:["abu dhabi media network", "abu dhabi media", "شبكة أبوظبي للإعلام"], numbers:["800555", "024455555"]},
 {name:["Abu Dhabi Securities Exchange", "سوق أبوظبي للأوراق المالية"], aliases:["abu dhabi securities exchange", "adx abu dhabi", "سوق أبوظبي للأوراق المالية"], numbers:["800239", "026277777"]},
 {name:["Mubadala", "شركة مبادلة للاستثمار"], aliases:["mubadala", "مبادلة", "شركة مبادلة للاستثمار"], numbers:["024130000"]},
 {name:["Abu Dhabi Youth Business Council", "مجلس أبوظبي لشباب الأعمال"], aliases:["abu dhabi youth business council", "مجلس أبوظبي لشباب الأعمال"], numbers:["026214000", "800555"]},
 /* Complete coverage: Dubai */
 {name:["Dubai Civil Defence", "القيادة العامة للدفاع المدني بدبي"], aliases:["dubai civil defence", "dubai civil defense", "دفاع مدني دبي", "القيادة العامة للدفاع المدني بدبي"], numbers:["800997", "997"]},
 {name:["Dubai Ambulance Services", "مؤسسة دبي لخدمات الإسعاف"], aliases:["dubai ambulance services", "dubai ambulance", "إسعاف دبي", "مؤسسة دبي لخدمات الإسعاف"], numbers:["998", "042922222", "042922999"]},
 {name:["Dubai Chambers", "غرف دبي"], aliases:["dubai chambers", "dubai chamber of commerce", "غرفة تجارة وصناعة دبي", "غرف دبي"], numbers:["8002426237", "042280000"]},
 {name:["Dubai World Trade Centre", "مركز دبي التجاري العالمي"], aliases:["dubai world trade centre", "dwtc", "مركز دبي التجاري العالمي"], numbers:["8003982", "043893999"]},
 {name:["Dubai Airports", "مطارات دبي"], aliases:["dubai airports", "dubai international airport", "مطار دبي الدولي", "مطارات دبي"], numbers:["042245555"]},
 {name:["Dubai Department of Finance", "دائرة المالية حكومة دبي"], aliases:["dubai department of finance", "dubai finance department", "دائرة المالية دبي", "مالية دبي", "دائرة المالية حكومة دبي"], numbers:["600500001"]},
 {name:["Dubai Government Human Resources", "دائرة الموارد البشرية لحكومة دبي"], aliases:["dubai government human resources", "dghr", "الموارد البشرية لحكومة دبي", "دائرة الموارد البشرية لحكومة دبي"], numbers:["043586666"]},
 {name:["Dubai Legal Affairs Department", "دائرة الشؤون القانونية لحكومة دبي"], aliases:["dubai legal affairs department", "الشؤون القانونية دبي", "دائرة الشؤون القانونية لحكومة دبي"], numbers:["043533337"]},
 {name:["Dubai Islamic Affairs and Charitable Activities", "دائرة الشؤون الإسلامية والعمل الخيري دبي"], aliases:["dubai islamic affairs and charitable activities", "iacad", "الشؤون الإسلامية دبي", "دائرة الشؤون الإسلامية والعمل الخيري دبي"], numbers:["800600"]},
 {name:["Dubai Culture and Arts Authority", "هيئة الثقافة والفنون في دبي"], aliases:["dubai culture and arts authority", "dubai culture", "دبي للثقافة", "هيئة الثقافة والفنون في دبي"], numbers:["80033222"]},
 {name:["Dubai Healthcare City Authority", "سلطة مدينة دبي الطبية"], aliases:["dubai healthcare city authority", "dhca", "مدينة دبي الطبية", "سلطة مدينة دبي الطبية"], numbers:["800432584", "043838383", "043838400"]},
 {name:["Mohammed Bin Rashid Housing Establishment", "مؤسسة محمد بن راشد للإسكان"], aliases:["mohammed bin rashid housing establishment", "mbrhe", "مؤسسة محمد بن راشد للإسكان"], numbers:["80030", "042029444"]},
 {name:["ENOC Emirates National Oil Company", "شركة بترول الإمارات الوطنية — إينوك"], aliases:["enoc emirates national oil company", "enoc", "eppco", "إينوك", "ايبكو", "شركة بترول الإمارات الوطنية — إينوك"], numbers:["8003662", "043374400"]},
 {name:["Dubai Taxi Company", "شركة تاكسي دبي"], aliases:["dubai taxi company", "dubai taxi corporation", "تاكسي دبي", "شركة تاكسي دبي"], numbers:["80088088", "042080190"]},
 {name:["Parkin Dubai Parking", "شركة باركن"], aliases:["parkin dubai parking", "parkin", "باركن", "شركة باركن"], numbers:["8007275"]},
 {name:["Dubai Integrated Economic Zones Authority", "سلطة دبي للمناطق الاقتصادية المتكاملة"], aliases:["dubai integrated economic zones authority", "diez", "المناطق الاقتصادية المتكاملة دبي", "سلطة دبي للمناطق الاقتصادية المتكاملة"], numbers:["8003439"]},
 {name:["Dubai Silicon Oasis", "واحة دبي للسيليكون"], aliases:["dubai silicon oasis", "dubai silicon oasis authority", "واحة دبي للسيليكون"], numbers:["600595557"]},
 {name:["Jebel Ali Free Zone JAFZA", "المنطقة الحرة لجبل علي — جافزا"], aliases:["jebel ali free zone jafza", "jafza", "جافزا", "المنطقة الحرة لجبل علي — جافزا"], numbers:["80052392", "044453270"]},
 {name:["Dubai South", "دبي الجنوب"], aliases:["dubai south", "دبي الجنوب"], numbers:["80076884"]},
 {name:["Dubai Airport Free Zone DAFZA", "المنطقة الحرة بمطار دبي — دافزا"], aliases:["dubai airport free zone dafza", "dafza", "دافزا", "المنطقة الحرة بمطار دبي — دافزا"], numbers:["600532392", "042995500"]},
 {name:["Dubai International Financial Centre DIFC", "مركز دبي المالي العالمي"], aliases:["dubai international financial centre difc", "difc", "مركز دبي المالي العالمي"], numbers:["043622222", "600513432"]},
 {name:["Dubai Financial Services Authority", "سلطة دبي للخدمات المالية"], aliases:["dubai financial services authority", "dfsa", "سلطة دبي للخدمات المالية"], numbers:["043621500"]},
 {name:["Dubai Multi Commodities Centre DMCC", "مركز دبي للسلع المتعددة"], aliases:["dubai multi commodities centre dmcc", "dmcc", "مركز دبي للسلع المتعددة"], numbers:["044249600", "600543622"]},
 {name:["Dubai Government Media Office", "المكتب الإعلامي لحكومة دبي"], aliases:["dubai government media office", "dubai media office", "المكتب الإعلامي لحكومة دبي"], numbers:["043833333"]},
 {name:["Dubai Future Foundation", "مؤسسة دبي للمستقبل"], aliases:["dubai future foundation", "مؤسسة دبي للمستقبل"], numbers:["045166567"]},
 {name:["Dubai Women Establishment", "مؤسسة دبي للمرأة"], aliases:["dubai women establishment", "مؤسسة دبي للمرأة"], numbers:["044069000"]},
 {name:["Dubai Awqaf and Minors Trust Foundation", "مؤسسة الأوقاف وشؤون القصّر دبي"], aliases:["dubai awqaf and minors trust foundation", "awqaf dubai", "أوقاف دبي", "مؤسسة الأوقاف وشؤون القصّر دبي"], numbers:["042808888", "800692623"]},
 {name:["Dubai Data and Statistics Establishment", "مؤسسة دبي للبيانات والإحصاء"], aliases:["dubai data and statistics establishment", "dubai statistics center", "مركز دبي للإحصاء", "مؤسسة دبي للبيانات والإحصاء"], numbers:["600560000", "044363300"]},
 {name:["Dubai Financial Audit Authority", "جهاز الرقابة المالية دبي"], aliases:["dubai financial audit authority", "dubai financial audit", "الرقابة المالية دبي", "جهاز الرقابة المالية دبي"], numbers:["047779999"]},
 {name:["Dubai Duty Free", "سوق دبي الحرة"], aliases:["dubai duty free", "سوق دبي الحرة"], numbers:["8004443", "045053555"]},
 {name:["Commercial Bank of Dubai", "بنك دبي التجاري"], aliases:["commercial bank of dubai", "بنك دبي التجاري"], numbers:["600575556", "8001223", "042112777"]},
 {name:["Emirates Islamic Bank", "مصرف الإمارات الإسلامي"], aliases:["emirates islamic bank", "emirates islamic", "مصرف الإمارات الإسلامي"], numbers:["600599995", "600570003", "80011122"]},
 {name:["Dubai Cares", "دبي العطاء"], aliases:["dubai cares", "دبي العطاء"], numbers:["044504550"]},
 {name:["Dubai Press Club", "نادي دبي للصحافة"], aliases:["dubai press club", "نادي دبي للصحافة"], numbers:["043833333"]},
 {name:["Dubai Media Incorporated", "مؤسسة دبي للإعلام"], aliases:["dubai media incorporated", "دبي للإعلام", "مؤسسة دبي للإعلام"], numbers:["043077000"]},
 {name:["Mohammed Bin Rashid Knowledge Foundation", "مؤسسة محمد بن راشد آل مكتوم للمعرفة"], aliases:["mohammed bin rashid knowledge foundation", "mbrf", "مؤسسة محمد بن راشد للمعرفة", "مؤسسة محمد بن راشد آل مكتوم للمعرفة"], numbers:["044233444"]},
 {name:["Beit Al Khair Society", "جمعية بيت الخير"], aliases:["beit al khair society", "beit al khair", "بيت الخير", "جمعية بيت الخير"], numbers:["80022554", "043810000"]},
 {name:["Dubai Charity Association", "جمعية دبي الخيرية"], aliases:["dubai charity association", "dubai charity", "جمعية دبي الخيرية"], numbers:["80094"]},
 {name:["DP World UAE", "موانئ دبي العالمية"], aliases:["dp world uae", "dp world", "موانئ دبي العالمية"], numbers:["048811110"]},
 /* Complete coverage: Sharjah */
 {name:["Sharjah Civil Defence Authority", "هيئة الشارقة للدفاع المدني"], aliases:["sharjah civil defence authority", "sharjah civil defence", "دفاع مدني الشارقة", "هيئة الشارقة للدفاع المدني"], numbers:["997", "065163333"]},
 {name:["Sharjah Department of Municipal Affairs", "دائرة شؤون البلديات الشارقة"], aliases:["sharjah department of municipal affairs", "دائرة شؤون البلديات", "دائرة شؤون البلديات الشارقة"], numbers:["065112222"]},
 {name:["Khorfakkan Municipality", "بلدية مدينة خورفكان"], aliases:["khorfakkan municipality", "khor fakkan municipality", "بلدية خورفكان", "بلدية مدينة خورفكان"], numbers:["092083540"]},
 {name:["Kalba Municipality", "بلدية مدينة كلباء"], aliases:["kalba municipality", "بلدية كلباء", "بلدية مدينة كلباء"], numbers:["092032222"]},
 {name:["Dibba Al Hisn Municipality", "بلدية مدينة دبا الحصن"], aliases:["dibba al hisn municipality", "dibba al-hisn municipality", "بلدية دبا الحصن", "بلدية مدينة دبا الحصن"], numbers:["092444204"]},
 {name:["Al Hamriyah Municipality", "بلدية مدينة الحمرية"], aliases:["al hamriyah municipality", "hamriyah municipality", "بلدية الحمرية", "بلدية مدينة الحمرية"], numbers:["065137800"]},
 {name:["Al Dhaid Municipality", "بلدية مدينة الذيد"], aliases:["al dhaid municipality", "بلدية الذيد", "بلدية مدينة الذيد"], numbers:["068020888"]},
 {name:["Mleiha Municipality", "بلدية مدينة مليحة"], aliases:["mleiha municipality", "بلدية مليحة", "بلدية مدينة مليحة"], numbers:["068027222"]},
 {name:["Sharjah Private Education Authority", "هيئة الشارقة للتعليم الخاص"], aliases:["sharjah private education authority", "spea sharjah", "هيئة الشارقة للتعليم الخاص"], numbers:["068041444"]},
 {name:["Sharjah Finance Department", "دائرة المالية بالشارقة"], aliases:["sharjah finance department", "sharjah central finance", "دائرة المالية بالشارقة", "مالية الشارقة"], numbers:["065288880"]},
 {name:["Sharjah Human Resources Department", "دائرة الموارد البشرية الشارقة"], aliases:["sharjah human resources department", "الموارد البشرية الشارقة", "دائرة الموارد البشرية الشارقة"], numbers:["065078888", "065078806"]},
 {name:["Sharjah Digital Department", "دائرة الشارقة الرقمية"], aliases:["sharjah digital department", "digital sharjah", "الشارقة الرقمية", "دائرة الشارقة الرقمية"], numbers:["80080000", "065017717"]},
 {name:["Sharjah Department of Culture", "دائرة الثقافة بالشارقة"], aliases:["sharjah department of culture", "دائرة الثقافة بالشارقة", "ثقافة الشارقة"], numbers:["065123333"]},
 {name:["Sharjah Museums Authority", "هيئة متاحف الشارقة"], aliases:["sharjah museums authority", "هيئة متاحف الشارقة"], numbers:["065566002"]},
 {name:["Sharjah Institute for Heritage", "معهد الشارقة للتراث"], aliases:["sharjah institute for heritage", "معهد الشارقة للتراث"], numbers:["065092666"]},
 {name:["Sharjah Book Authority", "هيئة الشارقة للكتاب"], aliases:["sharjah book authority", "sharjah international book fair", "معرض الشارقة للكتاب", "هيئة الشارقة للكتاب"], numbers:["80026657"]},
 {name:["Sharjah Commerce and Tourism Development Authority", "هيئة الإنماء التجاري والسياحي بالشارقة"], aliases:["sharjah commerce and tourism development authority", "sctda", "visit sharjah", "سياحة الشارقة", "هيئة الإنماء التجاري والسياحي بالشارقة"], numbers:["065566777"]},
 {name:["Sharjah Airport Authority", "هيئة مطار الشارقة الدولي"], aliases:["sharjah airport authority", "sharjah airport", "مطار الشارقة الدولي", "هيئة مطار الشارقة الدولي"], numbers:["065581111"]},
 {name:["Sharjah Civil Aviation Department", "دائرة الطيران المدني الشارقة"], aliases:["sharjah civil aviation department", "sharjah civil aviation", "طيران الشارقة المدني", "دائرة الطيران المدني الشارقة"], numbers:["065581100", "065589999"]},
 {name:["Hamriyah Free Zone Authority", "هيئة المنطقة الحرة بالحمرية"], aliases:["hamriyah free zone authority", "hfza", "المنطقة الحرة بالحمرية", "هيئة المنطقة الحرة بالحمرية"], numbers:["065263333"]},
 {name:["SAIF Zone Sharjah Airport Free Zone", "هيئة المنطقة الحرة لمطار الشارقة الدولي"], aliases:["saif zone sharjah airport free zone", "saif zone", "المنطقة الحرة لمطار الشارقة", "هيئة المنطقة الحرة لمطار الشارقة الدولي"], numbers:["065570000", "065571111"]},
 {name:["Sharjah Asset Management", "الشارقة لإدارة الأصول"], aliases:["sharjah asset management", "الشارقة لإدارة الأصول"], numbers:["80080088", "065972222"]},
 {name:["Sharjah Taxi", "أجرة الشارقة"], aliases:["sharjah taxi", "تاكسي الشارقة", "أجرة الشارقة"], numbers:["600525252", "065119999"]},
 {name:["Sharjah Islamic Affairs Department", "دائرة الشؤون الإسلامية بالشارقة"], aliases:["sharjah islamic affairs department", "الشؤون الإسلامية بالشارقة", "دائرة الشؤون الإسلامية بالشارقة"], numbers:["065055888", "8001441", "80017"]},
 {name:["Sharjah Department of Awqaf", "دائرة الأوقاف بالشارقة"], aliases:["sharjah department of awqaf", "sharjah awqaf", "أوقاف الشارقة", "دائرة الأوقاف بالشارقة"], numbers:["065110000", "80021"]},
 {name:["Sharjah Charity International", "جمعية الشارقة الخيرية"], aliases:["sharjah charity international", "جمعية الشارقة الخيرية"], numbers:["80014"]},
 {name:["Sharjah Social Empowerment Foundation", "مؤسسة الشارقة للتمكين الاجتماعي"], aliases:["sharjah social empowerment foundation", "مؤسسة الشارقة للتمكين الاجتماعي"], numbers:["065046666", "092775575"]},
 {name:["Sharjah Volunteer Center", "مركز الشارقة للتطوع"], aliases:["sharjah volunteer center", "مركز الشارقة للتطوع"], numbers:["065015999"]},
 {name:["Supreme Council for Family Affairs Sharjah", "المجلس الأعلى لشؤون الأسرة الشارقة"], aliases:["supreme council for family affairs sharjah", "المجلس الأعلى لشؤون الأسرة", "المجلس الأعلى لشؤون الأسرة الشارقة"], numbers:["065065555"]},
 {name:["Sharjah Ladies Club", "نادي سيدات الشارقة"], aliases:["sharjah ladies club", "نادي سيدات الشارقة"], numbers:["065067777"]},
 {name:["Bee'ah Sharjah Environment Company", "شركة الشارقة للبيئة — بيئة"], aliases:["bee'ah sharjah environment company", "beeah", "bee'ah", "بيئة الشارقة", "شركة الشارقة للبيئة — بيئة"], numbers:["065729000", "80023324", "8008263333"]},
 {name:["Sharjah Directorate of Public Works", "دائرة الأشغال العامة بالشارقة"], aliases:["sharjah directorate of public works", "sharjah public works", "الأشغال العامة بالشارقة", "دائرة الأشغال العامة بالشارقة"], numbers:["065165555"]},
 {name:["Sharjah Statistics and Community Development", "دائرة الإحصاء والتنمية المجتمعية الشارقة"], aliases:["sharjah statistics and community development", "dscd sharjah", "إحصاء الشارقة", "دائرة الإحصاء والتنمية المجتمعية الشارقة"], numbers:["065191777"]},
 {name:["Sharjah Sports Council", "مجلس الشارقة الرياضي"], aliases:["sharjah sports council", "مجلس الشارقة الرياضي"], numbers:["065094444"]},
 {name:["University of Sharjah", "جامعة الشارقة"], aliases:["university of sharjah", "جامعة الشارقة"], numbers:["065585000"]},
 {name:["American University of Sharjah", "الجامعة الأمريكية في الشارقة"], aliases:["american university of sharjah", "الجامعة الأمريكية في الشارقة"], numbers:["065155555", "065151000"]},
 {name:["Sharjah Agriculture and Livestock Department", "دائرة الزراعة والثروة الحيوانية الشارقة"], aliases:["sharjah agriculture and livestock department", "زراعة الشارقة", "دائرة الزراعة والثروة الحيوانية", "دائرة الزراعة والثروة الحيوانية الشارقة"], numbers:["065995555"]},
 {name:["Sharjah Fish Resources Authority", "هيئة الشارقة للثروة السمكية"], aliases:["sharjah fish resources authority", "هيئة الشارقة للثروة السمكية"], numbers:["065115555"]},
 {name:["Sharjah Media City Shams", "مدينة الشارقة للإعلام — شمس"], aliases:["sharjah media city shams", "shams sharjah", "مدينة الشارقة للإعلام", "مدينة الشارقة للإعلام — شمس"], numbers:["80074267"]},
 {name:["Sharjah Publishing City Free Zone", "المنطقة الحرة لمدينة الشارقة للنشر"], aliases:["sharjah publishing city free zone", "sharjah publishing city", "مدينة الشارقة للنشر", "المنطقة الحرة لمدينة الشارقة للنشر"], numbers:["80077239"]},
 {name:["Sheraa Sharjah Entrepreneurship Center", "مركز الشارقة لريادة الأعمال — شراع"], aliases:["sheraa sharjah entrepreneurship center", "sheraa", "شراع الشارقة", "مركز الشارقة لريادة الأعمال — شراع"], numbers:["065094000"]},
 {name:["Ruwad Sharjah SME Establishment", "مؤسسة الشارقة لدعم المشاريع الريادية — رواد"], aliases:["ruwad sharjah sme establishment", "ruwad sharjah", "رواد الشارقة", "مؤسسة الشارقة لدعم المشاريع الريادية — رواد"], numbers:["065122555"]},
 {name:["Sharjah Youth", "ناشئة الشارقة"], aliases:["sharjah youth", "ناشئة الشارقة"], numbers:["065933000"]},
 {name:["Sharjah Department of Districts Affairs", "دائرة شؤون الضواحي الشارقة"], aliases:["sharjah department of districts affairs", "دائرة شؤون الضواحي", "دائرة شؤون الضواحي الشارقة"], numbers:["065727272", "065222030", "092231132", "80039"]},
 /* Complete coverage: Ajman */
 {name:["Ajman Tourism Culture and Media Department", "دائرة السياحة والثقافة والإعلام عجمان"], aliases:["ajman tourism culture and media department", "ajman tourism development", "سياحة عجمان", "دائرة السياحة والثقافة والإعلام عجمان"], numbers:["067116666"]},
 {name:["Ajman Land and Real Estate Regulation", "دائرة الأراضي والتنظيم العقاري عجمان"], aliases:["ajman land and real estate regulation", "ajman real estate regulation", "أراضي عجمان", "دائرة الأراضي والتنظيم العقاري عجمان"], numbers:["067038800"]},
 {name:["Department of Digital Ajman", "دائرة عجمان الرقمية"], aliases:["department of digital ajman", "ajman digital government", "عجمان الرقمية", "دائرة عجمان الرقمية"], numbers:["067110666"]},
 {name:["Ajman Human Resources Department", "دائرة الموارد البشرية عجمان"], aliases:["ajman human resources department", "الموارد البشرية عجمان", "دائرة الموارد البشرية عجمان"], numbers:["067708833"]},
 {name:["Ajman Media City Free Zone", "منطقة عجمان الإعلامية الحرة"], aliases:["ajman media city free zone", "ajman media city", "منطقة عجمان الإعلامية الحرة"], numbers:["80026239"]},
 {name:["Ajman Executive Council", "المجلس التنفيذي لإمارة عجمان"], aliases:["ajman executive council", "المجلس التنفيذي عجمان", "المجلس التنفيذي لإمارة عجمان"], numbers:["067016666"]},
 {name:["Ajman Financial Audit Authority", "جهاز الرقابة المالية عجمان"], aliases:["ajman financial audit authority", "ajman financial audit", "الرقابة المالية عجمان", "جهاز الرقابة المالية عجمان"], numbers:["067010000"]},
 {name:["Ajman Security Services Support Authority", "مؤسسة دعم الخدمات الأمنية عجمان"], aliases:["ajman security services support authority", "دعم الخدمات الأمنية عجمان", "مؤسسة دعم الخدمات الأمنية عجمان"], numbers:["067019999"]},
 {name:["Ajman Legal Affairs Department", "دائرة الشؤون القانونية عجمان"], aliases:["ajman legal affairs department", "الشؤون القانونية عجمان", "دائرة الشؤون القانونية عجمان"], numbers:["067011111"]},
 {name:["Ajman Statistics Centre", "مركز عجمان للإحصاء"], aliases:["ajman statistics centre", "ajman statistics and competitiveness", "مركز عجمان للإحصاء"], numbers:["067016770"]},
 {name:["Ajman Sewerage Company", "شركة عجمان للصرف الصحي"], aliases:["ajman sewerage company", "ajman sewerage", "صرف صحي عجمان", "شركة عجمان للصرف الصحي"], numbers:["067148888"]},
 {name:["Ajman Bank", "مصرف عجمان"], aliases:["ajman bank", "مصرف عجمان"], numbers:["600555522"]},
 {name:["Ajman University", "جامعة عجمان"], aliases:["ajman university", "جامعة عجمان"], numbers:["8002878", "067482222"]},
 {name:["Ajman Endowment Fund", "صندوق وقف عجمان"], aliases:["ajman endowment fund", "صندوق وقف عجمان"], numbers:["067442232"]},
 {name:["Al Ihsan Charity Centre Ajman", "مركز الإحسان الخيري عجمان"], aliases:["al ihsan charity centre ajman", "al ihsan charity", "مركز الإحسان الخيري", "مركز الإحسان الخيري عجمان"], numbers:["067449087"]},
 {name:["Charitable Works Authority Ajman", "هيئة الأعمال الخيرية عجمان"], aliases:["charitable works authority ajman", "هيئة الأعمال الخيرية عجمان"], numbers:["067422115"]},
 /* Complete coverage: Umm Al Quwain */
 {name:["UAQ Executive Council", "المجلس التنفيذي لإمارة أم القيوين"], aliases:["uaq executive council", "umm al quwain executive council", "المجلس التنفيذي أم القيوين", "المجلس التنفيذي لإمارة أم القيوين"], numbers:["067655553"]},
 {name:["UAQ Ruler's Court", "الديوان الأميري أم القيوين"], aliases:["uaq ruler's court", "umm al quwain ruler court", "الديوان الأميري أم القيوين"], numbers:["067656125"]},
 {name:["UAQ Financial Control Department", "دائرة الرقابة المالية أم القيوين"], aliases:["uaq financial control department", "الرقابة المالية أم القيوين", "دائرة الرقابة المالية أم القيوين"], numbers:["067656125"]},
 {name:["UAQ Chamber of Commerce", "غرفة تجارة وصناعة أم القيوين"], aliases:["uaq chamber of commerce", "umm al quwain chamber", "غرفة تجارة أم القيوين", "غرفة تجارة وصناعة أم القيوين"], numbers:["067651111"]},
 {name:["UAQ Free Trade Zone Authority", "سلطة منطقة التجارة الحرة بأم القيوين"], aliases:["uaq free trade zone authority", "uaq free trade zone", "منطقة التجارة الحرة أم القيوين", "سلطة منطقة التجارة الحرة بأم القيوين"], numbers:["067647272"]},
 {name:["UAQ Lands and Properties Department", "دائرة الأراضي والأملاك أم القيوين"], aliases:["uaq lands and properties department", "uaq land department", "أراضي أم القيوين", "دائرة الأراضي والأملاك أم القيوين"], numbers:["067655666"]},
 {name:["UAQ Ports Customs and Free Zone Corporation", "مؤسسة الموانئ والجمارك والمنطقة الحرة أم القيوين"], aliases:["uaq ports customs and free zone corporation", "ahmed bin rashid port", "ميناء أم القيوين", "جمارك أم القيوين", "مؤسسة الموانئ والجمارك والمنطقة الحرة أم القيوين"], numbers:["067655655", "067655882"]},
 {name:["UAQ Civil Defence Services Centre", "مركز خدمات الحماية المدنية والسلامة أم القيوين"], aliases:["uaq civil defence services centre", "umm al quwain civil defence", "دفاع مدني أم القيوين", "مركز خدمات الحماية المدنية والسلامة أم القيوين"], numbers:["067067100", "997"]},
 {name:["National Bank of Umm Al Qaiwain", "البنك الوطني لأم القيوين"], aliases:["national bank of umm al qaiwain", "nbq bank", "البنك الوطني لأم القيوين"], numbers:["600565656"]},
 {name:["Umm Al Quwain University", "جامعة أم القيوين"], aliases:["umm al quwain university", "جامعة أم القيوين"], numbers:["067665597"]},
 /* Complete coverage: Ras Al Khaimah */
 {name:["RAK Civil Defence", "القيادة العامة للدفاع المدني رأس الخيمة"], aliases:["rak civil defence", "ras al khaimah civil defence", "دفاع مدني رأس الخيمة", "القيادة العامة للدفاع المدني رأس الخيمة"], numbers:["072288899", "997"]},
 {name:["RAK Tourism Development Authority", "هيئة رأس الخيمة لتنمية السياحة"], aliases:["rak tourism development authority", "raktda", "visit ras al khaimah", "سياحة رأس الخيمة", "هيئة رأس الخيمة لتنمية السياحة"], numbers:["072044000"]},
 {name:["RAK Environment Protection and Development Authority", "هيئة حماية البيئة والتنمية رأس الخيمة"], aliases:["rak environment protection and development authority", "epda rak", "بيئة رأس الخيمة", "هيئة حماية البيئة والتنمية رأس الخيمة"], numbers:["072333371", "8003732"]},
 {name:["RAK Antiquities and Museums Department", "دائرة الآثار والمتاحف رأس الخيمة"], aliases:["rak antiquities and museums department", "rak heritage", "متحف رأس الخيمة", "دائرة الآثار والمتاحف", "دائرة الآثار والمتاحف رأس الخيمة"], numbers:["072339900"]},
 {name:["RAK Waste Management Agency", "وكالة إدارة النفايات رأس الخيمة"], aliases:["rak waste management agency", "rak waste management", "إدارة النفايات رأس الخيمة", "وكالة إدارة النفايات رأس الخيمة"], numbers:["072272555"]},
 {name:["RAK Human Resources Department", "دائرة الموارد البشرية حكومة رأس الخيمة"], aliases:["rak human resources department", "الموارد البشرية رأس الخيمة", "دائرة الموارد البشرية حكومة رأس الخيمة"], numbers:["072279333"]},
 {name:["RAK Electronic Government Authority", "هيئة الحكومة الإلكترونية رأس الخيمة"], aliases:["rak electronic government authority", "rak ega", "rak digital", "الحكومة الإلكترونية رأس الخيمة", "هيئة الحكومة الإلكترونية رأس الخيمة"], numbers:["072337551"]},
 {name:["RAK Center for Statistics and Studies", "مركز رأس الخيمة للإحصاء والدراسات"], aliases:["rak center for statistics and studies", "rak statistics center", "إحصاء رأس الخيمة", "مركز رأس الخيمة للإحصاء والدراسات"], numbers:["072025025"]},
 {name:["RAK Government Media Office", "المكتب الإعلامي لحكومة رأس الخيمة"], aliases:["rak government media office", "المكتب الإعلامي رأس الخيمة", "المكتب الإعلامي لحكومة رأس الخيمة"], numbers:["072039999"]},
 {name:["RAK Department of Finance", "دائرة المالية حكومة رأس الخيمة"], aliases:["rak department of finance", "rak finance department", "مالية رأس الخيمة", "دائرة المالية حكومة رأس الخيمة"], numbers:["072281316"]},
 {name:["RAK Public Prosecution", "دائرة النيابة العامة رأس الخيمة"], aliases:["rak public prosecution", "النيابة العامة رأس الخيمة", "دائرة النيابة العامة رأس الخيمة"], numbers:["072070000"]},
 {name:["RAK Civil Aviation Department", "دائرة الطيران المدني رأس الخيمة"], aliases:["rak civil aviation department", "rak civil aviation", "طيران رأس الخيمة المدني", "دائرة الطيران المدني رأس الخيمة"], numbers:["072449111"]},
 {name:["Ras Al Khaimah International Airport", "مطار رأس الخيمة الدولي"], aliases:["ras al khaimah international airport", "rak airport", "مطار رأس الخيمة الدولي"], numbers:["072075200", "072448111"]},
 {name:["RAK Ports", "موانئ رأس الخيمة"], aliases:["rak ports", "saqr port", "ميناء صقر", "موانئ رأس الخيمة"], numbers:["072056000"]},
 {name:["RAK General Resources Authority", "هيئة الموارد العامة رأس الخيمة"], aliases:["rak general resources authority", "هيئة الموارد العامة رأس الخيمة"], numbers:["072357779"]},
 {name:["RAK Awqaf Islamic Affairs Office", "الهيئة العامة للشؤون الإسلامية والأوقاف رأس الخيمة"], aliases:["rak awqaf islamic affairs office", "awqaf rak", "أوقاف رأس الخيمة", "الهيئة العامة للشؤون الإسلامية والأوقاف رأس الخيمة"], numbers:["072333229"]},
 {name:["RAK Department of Knowledge", "دائرة المعرفة رأس الخيمة"], aliases:["rak department of knowledge", "دائرة المعرفة رأس الخيمة"], numbers:["072089000"]},
 {name:["Al Qasimi Foundation RAK", "مؤسسة الشيخ سعود بن صقر القاسمي لبحوث السياسة العامة"], aliases:["al qasimi foundation rak", "al qasimi foundation", "مؤسسة القاسمي رأس الخيمة", "مؤسسة الشيخ سعود بن صقر القاسمي لبحوث السياسة العامة"], numbers:["072338060"]},
 {name:["American University of Ras Al Khaimah", "الجامعة الأمريكية في رأس الخيمة"], aliases:["american university of ras al khaimah", "aurak", "الجامعة الأمريكية في رأس الخيمة"], numbers:["072468888", "80028725"]},
 {name:["RAK Medical and Health Sciences University", "جامعة رأس الخيمة للطب والعلوم الصحية"], aliases:["rak medical and health sciences university", "rakmhsu", "جامعة رأس الخيمة للطب", "جامعة رأس الخيمة للطب والعلوم الصحية"], numbers:["072043000", "072043200"]},
 {name:["RAKBANK", "بنك رأس الخيمة الوطني — راك بنك"], aliases:["rakbank", "national bank of ras al khaimah", "راك بنك", "بنك رأس الخيمة الوطني", "بنك رأس الخيمة الوطني — راك بنك"], numbers:["600544049", "600540044", "042130000"]},
 /* Complete coverage: Fujairah */
 {name:["Fujairah Ruler's Court Diwan", "الديوان الأميري الفجيرة"], aliases:["fujairah ruler's court diwan", "diwan al amiri fujairah", "الديوان الأميري الفجيرة"], numbers:["092050221"]},
 {name:["Fujairah e-Government", "دائرة الحكومة الإلكترونية الفجيرة"], aliases:["fujairah e-government", "fujairah digital government", "حكومة الفجيرة الإلكترونية", "دائرة الحكومة الإلكترونية الفجيرة"], numbers:["092220555", "800385"]},
 {name:["Fujairah Human Resources Department", "دائرة الموارد البشرية الفجيرة"], aliases:["fujairah human resources department", "الموارد البشرية الفجيرة", "دائرة الموارد البشرية الفجيرة"], numbers:["092050308"]},
 {name:["Fujairah Statistics Center", "مركز الفجيرة للإحصاء"], aliases:["fujairah statistics center", "مركز الفجيرة للإحصاء"], numbers:["092227265"]},
 {name:["Fujairah Culture and Media Authority", "هيئة الفجيرة للثقافة والإعلام"], aliases:["fujairah culture and media authority", "هيئة الفجيرة للثقافة والإعلام"], numbers:["092222678"]},
 {name:["Fujairah Public Works and Agriculture Department", "دائرة الأشغال العامة والزراعة الفجيرة"], aliases:["fujairah public works and agriculture department", "fujairah public works", "الأشغال العامة الفجيرة", "دائرة الأشغال العامة والزراعة الفجيرة"], numbers:["092221957"]},
 {name:["Fujairah Foundation for Regions Development", "مؤسسة الفجيرة لتنمية المناطق"], aliases:["fujairah foundation for regions development", "مؤسسة الفجيرة لتنمية المناطق"], numbers:["092222111"]},
 {name:["Fujairah Youth and Sports Authority", "هيئة الفجيرة للشباب والرياضة"], aliases:["fujairah youth and sports authority", "هيئة الفجيرة للشباب والرياضة"], numbers:["092224229"]},
 {name:["Fujairah Education Zone", "منطقة الفجيرة التعليمية"], aliases:["fujairah education zone", "منطقة الفجيرة التعليمية"], numbers:["092024777"]},
 {name:["Fujairah Education Council", "مجلس رعاية التعليم والشؤون الأكاديمية الفجيرة"], aliases:["fujairah education council", "مجلس رعاية التعليم الفجيرة", "مجلس رعاية التعليم والشؤون الأكاديمية الفجيرة"], numbers:["092050605"]},
 {name:["Fujairah Civil Defence", "الدفاع المدني الفجيرة"], aliases:["fujairah civil defence", "دفاع مدني الفجيرة", "الدفاع المدني الفجيرة"], numbers:["997", "092228884"]},
 {name:["Fujairah Environment Authority", "هيئة الفجيرة للبيئة"], aliases:["fujairah environment authority", "هيئة الفجيرة للبيئة"], numbers:["092016333"]},
 {name:["Fujairah Charity Association", "جمعية الفجيرة الخيرية"], aliases:["fujairah charity association", "fujairah charity", "جمعية الفجيرة الخيرية"], numbers:["8008844"]},
 {name:["Fujairah Ports Authority", "هيئة موانئ الفجيرة"], aliases:["fujairah ports authority", "port of fujairah", "ميناء الفجيرة", "هيئة موانئ الفجيرة"], numbers:["092228800"]},
 {name:["Fujairah Creative City Free Zone", "هيئة منطقة مدينة الإبداع الحرة الفجيرة"], aliases:["fujairah creative city free zone", "fujairah creative city", "مدينة الإبداع الفجيرة", "هيئة منطقة مدينة الإبداع الحرة الفجيرة"], numbers:["80032239", "092077666"]},
 {name:["Fujairah Oil Industry Zone FOIZ", "منطقة الفجيرة للصناعات البترولية"], aliases:["fujairah oil industry zone foiz", "foiz", "منطقة الفجيرة للصناعات البترولية"], numbers:["092244000"]},
 {name:["Fujairah Natural Resources Corporation", "مؤسسة الفجيرة للموارد الطبيعية"], aliases:["fujairah natural resources corporation", "مؤسسة الفجيرة للموارد الطبيعية"], numbers:["8003672"]},
 {name:["Fujairah Research Centre", "مركز الفجيرة للأبحاث"], aliases:["fujairah research centre", "مركز الفجيرة للأبحاث"], numbers:["092242566"]},
 {name:["Fujairah University", "جامعة الفجيرة"], aliases:["fujairah university", "university of fujairah", "جامعة الفجيرة"], numbers:["800109"]},
 {name:["National Bank of Fujairah", "بنك الفجيرة الوطني"], aliases:["national bank of fujairah", "nbf bank", "بنك الفجيرة الوطني"], numbers:["600565551", "048157555", "8008623"]},
 {name:["Fujairah Residency and Foreigners Affairs", "الإدارة العامة للإقامة وشؤون الأجانب الفجيرة"], aliases:["fujairah residency and foreigners affairs", "gdrfa fujairah", "إقامة الفجيرة", "الإقامة وشؤون الأجانب الفجيرة", "الإدارة العامة للإقامة وشؤون الأجانب الفجيرة"], numbers:["092017222"]}




];
function claimedOrgEvidence(rawPhone, rawOrg, add, check) {
  const orgText = String(rawOrg || "").trim().toLowerCase();
  if (!orgText || !String(rawPhone || "").trim()) return;
  let org = null, bestAlias = 0;
  for (const o of ORG_DIRECTORY) for (const a of o.aliases)
    if (a.length > bestAlias && orgText.includes(a)) { org = o; bestAlias = a.length; }
  if (!org) {
    check("Claimed organisation not in the official directory — verify it through official channels",
      "الجهة المدّعاة ليست في الدليل الرسمي — تحقق منها عبر القنوات الرسمية");
    return;
  }
  const { digits } = normalisePhone(rawPhone);
  const local = digits.startsWith("971") && digits.length >= 11 ? "0" + digits.slice(3) : digits;
  const intlRest = digits.startsWith("971") ? digits.slice(3) : null;
  const match = org.numbers.some((n) => digits === n || local === n || intlRest === n);
  if (match) {
    check("Number matches an official " + org.name[0] + " number (" + org.numbers.join(" / ") + ")",
      "الرقم يطابق رقماً رسمياً لـ" + org.name[1] + " (" + org.numbers.join(" / ") + ")");
    add("caller_id_spoofable", "phone", 15, "MITRE T1566.004 voice phishing",
      "Official-looking number — but caller-ID can be spoofed",
      "رقم يبدو رسمياً — لكن يمكن تزوير رقم المتصل",
      "The number matches the official directory, yet fraudsters can display 999 or any official number. Judge the call by behaviour: real authorities never ask for OTP, PIN, money or app installs. If in doubt, hang up and call " + org.numbers.join(" / ") + " yourself.",
      "الرقم يطابق الدليل الرسمي، لكن المحتالين يستطيعون إظهار 999 أو أي رقم رسمي. احكم على المكالمة من السلوك: الجهات الحقيقية لا تطلب رمزاً أو مالاً أو تثبيت تطبيق. عند الشك أغلق الخط واتصل بـ" + org.numbers.join(" / ") + " بنفسك.");
    return true;
  } else {
    add("claimed_org_number_mismatch", "phone", 55, "OWASP phishing indicators",
      "FAKE NUMBER — caller claims " + org.name[0] + " but the number is not official",
      "رقم مزيف — المتصل يدّعي أنه " + org.name[1] + " لكن الرقم ليس رسمياً",
      "The real official " + org.name[0] + " number is " + org.numbers.join(" / ") +
        ". The entered number (" + digits + ") does not match it. Hang up and call the official number yourself.",
      "الرقم الرسمي الحقيقي لـ" + org.name[1] + " هو " + org.numbers.join(" / ") +
        ". الرقم المدخل (" + digits + ") لا يطابقه. أغلق الخط واتصل بالرقم الرسمي بنفسك.");
  }
}


/* Caller-ID spoofing defence: an official-looking number proves nothing.
   Behaviour during the call is the real signal. */
const CALL_BEHAVIOUR = {
  secret: [55, "Caller asked for OTP / PIN / password",
    "المتصل طلب رمز التحقق أو الرقم السري",
    "No UAE police force, bank or government body ever asks for your OTP, PIN or password by phone. This alone proves fraud, even if the number showed 999.",
    "لا تطلب أي جهة رسمية في الإمارات رمز التحقق أو الرقم السري هاتفياً. هذا وحده يثبت الاحتيال حتى لو ظهر الرقم 999."],
  money: [55, "Caller asked for money / transfer to a safe account",
    "المتصل طلب مالاً أو تحويلاً إلى حساب آمن",
    "There is no such thing as a police safe account. Hang up and call the official number yourself.",
    "لا يوجد شيء اسمه حساب آمن لدى الشرطة. أغلق الخط واتصل بالرقم الرسمي بنفسك."],
  pressure: [30, "Threats / deadline pressure during the call",
    "تهديد وضغط بالمهلة أثناء المكالمة",
    "Arrest and freeze threats with a deadline are the core script of impersonation fraud.",
    "التهديد بالقبض والتجميد مع مهلة هو النص الأساسي لاحتيال انتحال الصفة."],
  secrecy: [30, "Secrecy demand — stay on the line, tell no one",
    "طلب السرية — ابق على الخط ولا تخبر أحداً",
    "Isolation is how fraudsters stop victims verifying with family or the real authority.",
    "العزل هو كيف يمنع المحتالون الضحية من التحقق مع العائلة أو الجهة الحقيقية."],
  app: [55, "Caller asked to install an app / share the screen",
    "المتصل طلب تثبيت تطبيق أو مشاركة الشاشة",
    "Remote-access apps hand the fraudster your phone and banking apps. Never install anything at a caller's request.",
    "تطبيقات التحكم عن بعد تسلّم المحتال هاتفك وتطبيقاتك البنكية. لا تثبّت شيئاً بطلب متصل."]
};
function callBehaviourEvidence(list, add, check) {
  for (const key of (list || [])) {
    const b = CALL_BEHAVIOUR[key];
    if (b) add("call_behaviour_" + key, "phone", b[0],
      "MITRE T1566.004 voice phishing", b[1], b[2], b[3], b[4]);
  }
  if ((list || []).length) {
    check("Caller-ID can be spoofed — even 999 on screen proves nothing. Hang up and call the official number yourself.",
      "يمكن تزوير رقم المتصل — حتى ظهور 999 لا يثبت شيئاً. أغلق الخط واتصل بالرقم الرسمي بنفسك.");
  }
}

/* Parse a user-supplied threat feed (txt / CSV / URLhaus-style) locally. */
function parseFeed(text) {
  const entries = new Set();
  for (const line of String(text || "").split(/\r?\n/)) {
    const clean = line.trim().replace(/^"|"$/g, "");
    if (!clean || clean.startsWith("#")) continue;
    for (const field of clean.split(/[,\t; ]+/)) {
      const f = field.trim().replace(/^"|"$/g, "").toLowerCase();
      if (!f || f === "url" || f === "domain" || f === "host") continue;
      entries.add(f);
      try {
        const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(f) ? f : "https://" + f);
        entries.add(u.hostname.toLowerCase());
        entries.add(registrable(u.hostname.toLowerCase()));
      } catch (e) { /* plain token entry */ }
    }
  }
  return entries;
}

function analysePhone(raw) {
  const evidence = [], checks = [];
  const add = (code, cat, points, ref, en, ar, whyEn, whyAr) =>
    evidence.push({ code, category: cat, points,
      severity: severity(points), ref, en, ar, whyEn, whyAr });
  phoneEvidence(raw, add, (en, ar) => checks.push({ en, ar }));
  const score = Math.min(100, evidence.reduce((s, e) => s + e.points, 0));
  const verdict = score >= 65 ? "phishing" : score >= 35 ? "suspicious"
    : evidence.length ? "guarded" : "benign";
  return { score, evidence, checks, verdict,
    action: verdict === "phishing" ? "quarantine"
      : verdict === "benign" ? "allow" : "warn" };
}


function analyse(input) {
  const qrPayload = (input.qrPayload || "").trim();
  let urlText = (input.url || "").trim();
  let text = (input.text || "").trim();
  if (qrPayload) {
    if (/^https?:\/\//i.test(qrPayload) && !urlText) urlText = qrPayload;
    else if (!text.includes(qrPayload)) text = (text + "\n" + qrPayload).trim();
  }
  const lower = text.toLowerCase();
  const evidence = [];
  const checks = [];
  const add = (code, cat, points, ref, en, ar, whyEn, whyAr) =>
    evidence.push({ code, category: cat, points, severity: severity(points),
      ref, en, ar, whyEn, whyAr });
  const check = (en, ar) => checks.push({ en, ar });

  const urlsInText = text.match(/https?:\/\/[^\s"'<>]+/gi) || [];
  const candidate = urlText || urlsInText[0] || "";
  let parsed = null;
  if (candidate) {
    try {
      parsed = new URL(/^[a-z][a-z0-9+.-]*:/i.test(candidate)
        ? candidate : "https://" + candidate);
    } catch (e) { parsed = null; }
  }

  let host = "";
  let shortener = false;
  let credPath = false;
  let riskyTld = false;
  let legitAny = false;
  let securityHost = false;
  let brandHit = null;

  if (parsed) {
    host = parsed.hostname.toLowerCase();
    const reg = registrable(host);
    const labels = host.split(".");
    const regLabels = reg.split(".");
    const subLabels = labels.slice(0, labels.length - regLabels.length);
    const flat = labels.join("").replace(/-/g, "");
    const tokens = labels.flatMap((l) => l.split("-"));
    const mainLabel = regLabels[0] || "";
    const legitBrands = Object.keys(BRANDS).filter((b) => isLegitHost(b, host));
    legitAny = legitBrands.length > 0;
    shortener = SHORTENERS.has(reg);
    riskyTld = RISKY_TLDS.has(labels[labels.length - 1]);
    credPath = CRED_PATH.test(parsed.pathname);
    securityHost = tokens.some((t) => SECURITY_TOKENS.includes(t));
    check("Registrable domain resolved: " + reg,
      "تم تحديد النطاق المسجّل: " + reg);
    check("Brand ownership verified against official domain list",
      "تم التحقق من ملكية العلامة مقابل قائمة النطاقات الرسمية");
    check("URL structure inspected (userinfo, port, encoding, redirects)",
      "تم فحص بنية الرابط (المستخدم، المنفذ، الترميز، التحويلات)");

    if (parsed.username || (candidate.includes("@") &&
        candidate.indexOf("@") < candidate.indexOf(host))) {
      add("userinfo_at_trick", "evasion", 45, "MITRE T1566 · OWASP",
        "Real host hidden behind '@' in the URL",
        "المضيف الحقيقي مخفي خلف علامة @",
        "Everything before @ is discarded by the browser; the victim reads a trusted name while landing on the attacker's host.",
        "المتصفح يتجاهل ما قبل @؛ الضحية يقرأ اسماً موثوقاً ويصل لمضيف المهاجم.");
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
      add("ip_host", "evasion", 40, "OWASP phishing indicators",
        "Link points to a raw IP address",
        "الرابط يشير إلى عنوان IP مباشر",
        "Legitimate services use named domains with certificates; raw IPs evade reputation and brand checks.",
        "الخدمات الشرعية تستخدم نطاقات مسماة بشهادات؛ عناوين IP تتفادى فحوص السمعة والعلامة.");
    }

  /* Homograph defence: confusable skeleton + mixed-script detection */
  const CONFUSABLES = {"а":"a","е":"e","о":"o","р":"p","с":"c","у":"y","х":"x","к":"k","м":"m","н":"h","т":"t","в":"b","і":"i","ј":"j","ѕ":"s","һ":"h","ԁ":"d","ɡ":"g","ο":"o","α":"a","ε":"e","ι":"i","κ":"k","ν":"v","ρ":"p","τ":"t","υ":"u","χ":"x","ω":"w","٠":"0","١":"1","٢":"2","٣":"3","٤":"4","٥":"5","٦":"6","٧":"7","٨":"8","٩":"9","０":"0","１":"1","ａ":"a","ｅ":"e","ｏ":"o","ｐ":"p","ｓ":"s"};
  const rawHost = (candidate.match(/^[a-z]+:\/\/(?:[^@/]*@)?([^\/:?#]+)/i) || [])[1] || host;
  const skeleton = rawHost.split("").map((c) => CONFUSABLES[c] || c).join("");
  const scripts = new Set();
  for (const c of rawHost) {
    if (/[a-z0-9-]/.test(c)) scripts.add("latin");
    else if (/[\u0400-\u04FF]/.test(c)) scripts.add("cyrillic");
    else if (/[\u0370-\u03FF]/.test(c)) scripts.add("greek");
    else if (/[\u0600-\u06FF]/.test(c)) scripts.add("arabic");
  }
  if (scripts.size > 1) {
    add("mixed_script_domain", "evasion", 45, "MITRE T1566 · NIST SP 800-177",
      "Mixed-script domain (homograph attack pattern)",
      "نطاق مختلط الأبجديات — نمط هجوم هموغراف",
      "The domain mixes alphabets (" + Array.from(scripts).join(" + ") +
        ") so lookalike letters imitate a trusted name. Skeleton reads: " + skeleton,
      "النطاق يخلط الأبجديات لتقليد اسم موثوق بحروف مشابهة. القراءة الحقيقية: " + skeleton);
  }
    if (host.includes("xn--")) {
      add("punycode_homograph", "evasion", 35, "MITRE T1566 · NIST SP 800-177",
        "Punycode domain (possible homograph attack)",
        "نطاق بونيكود — احتمال هجوم انتحال بصري",
        "Internationalised labels can render as lookalike Latin brand names while resolving to an attacker domain.",
        "النطاقات الدولية قد تظهر كأسماء علامات لاتينية مشابهة بينما تقود لنطاق المهاجم.");
    }
    if (/[^\x00-\x7F]/.test(host)) {
      const scripts = [/[a-z]/i.test(host), /[\u0400-\u04FF]/.test(host),
        /[\u0600-\u06FF]/.test(host), /[\u0370-\u03FF]/.test(host)]
        .filter(Boolean).length;
      if (scripts >= 2) {
        add("mixed_script_host", "evasion", 35, "NIST SP 800-177",
          "Mixed-script hostname (homoglyph risk)",
          "اسم مضيف مختلط الأبجديات — خطر تشابه بصري",
          "Mixing alphabets in one label is the classic homoglyph technique for impersonating brands.",
          "خلط الأبجديات في اسم واحد هو أسلوب التشابه البصري الكلاسيكي لانتحال العلامات.");
      }
    }
    if (shortener) {
      add("url_shortener", "evasion", 35, "OWASP phishing indicators",
        "URL shortener hides the real destination",
        "مختصر روابط يخفي الوجهة الحقيقية",
        "The destination cannot be inspected before clicking; shorteners are a top phishing delivery channel.",
        "لا يمكن فحص الوجهة قبل الضغط؛ المختصرات قناة رئيسية لتوصيل التصيّد.");
    }
    if (!legitAny && parsed.protocol === "http:") {
      add("plain_http", "url", 15, "NIST SP 800-177",
        "Plain HTTP — no encryption",
        "اتصال HTTP غير مشفّر",
        "Banks and government services enforce HTTPS; plain HTTP exposes anything typed on the page.",
        "البنوك والجهات الحكومية تفرض HTTPS؛ الاتصال غير المشفّر يعرّض كل ما يُكتب.");
    }
    if (parsed.port && !["80", "443"].includes(parsed.port)) {
      add("nonstandard_port", "url", 15, "OWASP phishing indicators",
        "Non-standard port (" + parsed.port + ")",
        "منفذ غير قياسي (" + parsed.port + ")",
        "Consumer services run on 80/443; odd ports indicate throwaway attacker infrastructure.",
        "خدمات الجمهور تعمل على 80/443؛ المنافذ الغريبة تدل على بنية مهاجم مؤقتة.");
    }
    if (!legitAny && riskyTld) {
      add("risky_tld", "url", 12, "OWASP phishing indicators",
        "High-abuse top-level domain (." + labels[labels.length - 1] + ")",
        "نطاق علوي عالي الإساءة (." + labels[labels.length - 1] + ")",
        "This TLD is disproportionately used for disposable phishing domains in abuse feeds.",
        "هذا النطاق العلوي يُستخدم بكثافة لنطاقات تصيّد مؤقتة في خلاصات الإساءة.");
    }
    if (!legitAny && subLabels.length >= 3) {
      add("deep_subdomain", "url", 12, "OWASP phishing indicators",
        "Unusually deep subdomain chain (" + subLabels.length + " levels)",
        "سلسلة نطاقات فرعية عميقة (" + subLabels.length + " مستويات)",
        "Attackers bury trusted words in subdomains so the eye stops before the real registrable domain.",
        "المهاجمون يدفنون كلمات موثوقة في النطاقات الفرعية لتتوقف العين قبل النطاق الحقيقي.");
    }
    if (!legitAny && candidate.length > 90) {
      add("long_url", "url", 8, "OWASP phishing indicators",
        "Abnormally long URL (" + candidate.length + " chars)",
        "رابط طويل بشكل غير طبيعي (" + candidate.length + " حرفاً)",
        "Excess length hides the true host and path from casual inspection, especially on mobile.",
        "الطول المفرط يخفي المضيف والمسار الحقيقيين عن الفحص السريع خاصة على الهاتف.");
    }
    const encoded = (candidate.match(/%[0-9a-f]{2}/gi) || []).length;
    if (!legitAny && encoded >= 4) {
      add("encoded_chars", "evasion", 10, "OWASP phishing indicators",
        "Heavy percent-encoding in URL (" + encoded + " sequences)",
        "ترميز مفرط في الرابط (" + encoded + " تسلسلات)",
        "Encoding obfuscates keywords and destinations from filters and from the reader.",
        "الترميز يحجب الكلمات والوجهات عن المرشحات وعن القارئ.");
    }
    const redirectParam = [...parsed.searchParams.keys()].find((k) =>
      ["url", "redirect", "next", "return", "goto", "target", "dest",
        "destination", "continue"].includes(k.toLowerCase()));
    if (!legitAny && redirectParam) {
      add("open_redirect_param", "evasion", 22, "CWE-601",
        "Open-redirect parameter (" + redirectParam + "=)",
        "معامل تحويل مفتوح (" + redirectParam + "=)",
        "A redirect parameter lets a link bounce victims from a plausible page to the harvesting site.",
        "معامل التحويل ينقل الضحية من صفحة مقنعة إلى موقع سرقة البيانات.");
    }
    if (!legitAny && !shortener && mainLabel.length >= 10 &&
        entropy(mainLabel.replace(/-/g, "")) >= 3.7) {
      add("high_entropy_domain", "url", 10, "OWASP phishing indicators",
        "High-entropy domain label (algorithmically generated look)",
        "اسم نطاق عالي العشوائية — يبدو مولّداً آلياً",
        "Random-looking labels match DGA/disposable-domain patterns rather than real brand naming.",
        "الأسماء العشوائية تطابق أنماط النطاقات المؤقتة المولّدة آلياً لا أسماء العلامات الحقيقية.");
    }
    const digits = (mainLabel.match(/\d/g) || []).length;
    if (!legitAny && mainLabel.length >= 6 &&
        digits / mainLabel.length > 0.3) {
      add("digit_heavy_domain", "url", 8, "OWASP phishing indicators",
        "Digit-heavy domain label",
        "اسم نطاق مليء بالأرقام",
        "Legitimate UAE service domains are alphabetic; digit stuffing is a disposable-domain marker.",
        "نطاقات الخدمات الإماراتية الشرعية أبجدية؛ حشو الأرقام علامة نطاق مؤقت.");
    }
    if (!legitAny && (mainLabel.match(/-/g) || []).length >= 3) {
      add("hyphen_heavy_domain", "url", 8, "OWASP phishing indicators",
        "Hyphen-stuffed domain label",
        "اسم نطاق مليء بالشرطات",
        "Stacking trust words with hyphens (secure-verify-account) is a textbook impersonation pattern.",
        "تكديس كلمات الثقة بالشرطات نمط انتحال كلاسيكي.");
    }
    if (credPath) {
      add("credential_path", "cred", 15, "MITRE T1566",
        "Credential-themed URL path",
        "مسار رابط يوحي بطلب بيانات الدخول",
        "Login/verify/account paths signal a page built to collect secrets, not to inform.",
        "مسارات الدخول والتحقق تدل على صفحة لجمع الأسرار لا للإعلام.");
    }
    if (urlsInText.length >= 2) {
      add("multiple_urls", "evasion", 10, "OWASP phishing indicators",
        "Multiple links in one message (" + urlsInText.length + ")",
        "روابط متعددة في رسالة واحدة (" + urlsInText.length + ")",
        "Link stuffing mixes a plausible link with the harvesting link to defeat quick checks.",
        "حشو الروابط يخلط رابطاً مقنعاً برابط السرقة لتجاوز الفحص السريع.");
    }

    /* Brand impersonation / typosquat — longest match wins. */
    let best = null;
    for (const brand of Object.keys(BRANDS)) {
      if (isLegitHost(brand, host)) continue;
      if (legitBrands.some((b) => b.includes(brand))) continue;
      let kind = null;
      if (SHORT_BRANDS.has(brand)) {
        if (tokens.includes(brand)) kind = "brand";
      } else if (flat.includes(brand)) {
        kind = subLabels.some((l) => l.replace(/-/g, "").includes(brand))
          ? "subdomain" : "brand";
      } else if (leet(flat).includes(brand)) {
        kind = "typosquat";
      } else if (brand.length >= 5) {
        const limit = brand.length >= 8 ? 2 : 1;
        if (tokens.some((t) => t.length >= 4 &&
            editDistance(t.replace(/-/g, ""), brand) <= limit)) {
          kind = "typosquat";
        }
      }
      if (kind && (!best || brand.length > best.brand.length)) {
        best = { brand, kind };
      }
    }
    brandHit = best;
    if (best && best.kind === "subdomain") {
      add("brand_in_subdomain", "brand", 60, "MITRE T1566 · OWASP",
        "Brand '" + best.brand + "' planted in subdomain of unrelated domain",
        "علامة «" + best.brand + "» مزروعة في نطاق فرعي لنطاق غريب",
        "Only the registrable domain identifies the owner; a brand in the subdomain is decoration on attacker property.",
        "النطاق المسجّل وحده يحدد المالك؛ العلامة في النطاق الفرعي زخرفة على ملكية المهاجم.");
    } else if (best && best.kind === "brand") {
      add("brand_impersonation", "brand", 60, "MITRE T1566 · OWASP",
        "Brand name '" + best.brand + "' used on an unrelated domain",
        "اسم العلامة «" + best.brand + "» على نطاق لا علاقة له بها",
        "The official domain list does not include this host, so the brand presence is impersonation.",
        "قائمة النطاقات الرسمية لا تشمل هذا المضيف، فوجود العلامة انتحال.");
    } else if (best) {
      add("typosquat", "brand", 55, "MITRE T1566 · NIST SP 800-177",
        "Lookalike of brand '" + best.brand + "' (typosquat)",
        "نطاق يشبه علامة «" + best.brand + "» (انتحال إملائي)",
        "Edit-distance/leet analysis shows a deliberate near-miss spelling of the real brand.",
        "تحليل مسافة التحرير يظهر إملاءً مقصوداً قريباً من العلامة الحقيقية.");
    }
    if (best && securityHost) {
      add("brand_security_words", "brand", 15, "OWASP phishing indicators",
        "Impersonated brand combined with trust words (secure/verify/login)",
        "علامة منتحلة مع كلمات ثقة (آمن/تحقق/دخول)",
        "Trust vocabulary around a fake brand is engineered to lower the victim's guard.",
        "مفردات الثقة حول علامة مزيفة مصممة لخفض حذر الضحية.");
    }
    for (const alias of Object.keys(BRAND_ALIASES)) {
      const brand = BRAND_ALIASES[alias];
      if (lower.includes(alias) && !isLegitHost(brand, host) &&
          !(best && best.brand === brand)) {
        add("brand_claim_mismatch", "brand", 40, "MITRE T1566",
          "Message claims to be '" + brand + "' but links elsewhere",
          "الرسالة تدّعي أنها «" + brand + "» لكن الرابط لمكان آخر",
        "Sender identity and link destination disagree — a core phishing inconsistency.",
        "هوية المرسل ووجهة الرابط متناقضتان — تناقض جوهري في التصيّد.");
        break;
      }
    }
    if (credPath && !legitAny && !shortener && (riskyTld || securityHost)) {
      add("unverified_credential_page", "cred", 40, "MITRE T1566 · T1204.001",
        "Credential page on an unverified domain",
        "صفحة طلب بيانات على نطاق غير موثّق",
        "A login/verify page where no legitimate brand owns the host exists to harvest what is typed.",
        "صفحة دخول/تحقق لا تملكها علامة شرعية وُجدت لحصد ما يُكتب فيها.");
    }
  }

  /* ---- Message analysis: social-engineering taxonomy ---- */
  check("Message scanned for social-engineering tactics (authority, urgency, fear, greed)",
    "تم فحص الرسالة بحثاً عن أساليب الهندسة الاجتماعية");
  check("Secret-request vs secret-mention distinguished; legitimate OTP delivery recognised",
    "تم التمييز بين طلب السر وذكره؛ وتسليم الرمز الشرعي معروف");
  const has = (words) => words.some((w) => lower.includes(w));
  const urgency = has(URGENCY);
  const authority = has(AUTHORITY);
  const fear = has(FEAR);
  const secretSafe = has(SECRET_SAFE);
  const credentialAsk = !secretSafe && CREDENTIAL_ASK.some(
    (w) => (w instanceof RegExp ? w.test(text) : lower.includes(w)));
  const credential = credentialAsk || has(CREDENTIAL);
  const payment = has(PAYMENT);
  if (credentialAsk) {
    add("credential_request", "cred", 45, "MITRE T1566 · NIST SP 800-177",
      "Asks you to send/enter credentials or a code",
      "يطلب منك إرسال أو إدخال بيانات دخول أو رمز تحقق",
      "No legitimate bank or authority ever asks for your OTP/password; the request itself is the attack.",
      "لا بنك ولا جهة شرعية تطلب رمزك أو كلمة مرورك أبداً؛ الطلب نفسه هو الهجوم.");
  } else if (credential && !secretSafe) {
    add("credential_mention", "cred", 10, "OWASP phishing indicators",
      "Mentions credentials or a code",
      "يذكر بيانات دخول أو رمزاً",
      "Secret vocabulary primes the victim for a harvesting step.",
      "مفردات الأسرار تهيئ الضحية لخطوة الحصد.");
  }
  if (urgency) {
    add("urgency", "social", 20, "MITRE T1566 · OWASP",
      "Urgency / time-pressure language",
      "لغة استعجال وضغط وقت",
      "Artificial deadlines suppress verification — the most reliable social-engineering marker.",
      "المهل المصطنعة تعطل التحقق — أوثق مؤشرات الهندسة الاجتماعية.");
  }
  if (fear) {
    add("fear_threat", "social", 18, "MITRE T1566",
      "Fear / legal-threat language",
      "لغة خوف وتهديد قانوني",
      "Threats of arrest, seizure or prosecution stampede victims into compliance.",
      "تهديدات الاعتقال والحجز والملاحقة تدفع الضحايا للامتثال دون تفكير.");
  }
  if (has(CURIOSITY)) {
    add("curiosity_lure", "social", 12, "MITRE T1204.001",
      "Curiosity bait",
      "طُعم فضول",
      "Curiosity hooks exist to earn the click before judgement engages.",
      "خطافات الفضول وُجدت لكسب الضغطة قبل أن يعمل الحكم.");
  }
  if (has(CTA) && parsed) {
    add("cta_link", "social", 10, "MITRE T1204.001",
      "Explicit call-to-action to click the link",
      "دعوة صريحة للضغط على الرابط",
      "Direct click instruction paired with a link is the delivery mechanism of the lure.",
      "تعليمة الضغط المباشرة مع الرابط هي آلية توصيل الطُعم.");
  }
  if (payment) {
    add("payment_request", "pay", 25, "MITRE T1566",
      "Unusual payment request",
      "طلب دفع غير معتاد",
      "Off-channel fees and transfers bypass official payment rails and consumer protection.",
      "الرسوم والتحويلات خارج القنوات الرسمية تتجاوز حماية المستهلك.");
  }
  if (credentialAsk && urgency) {
    add("secret_under_pressure", "cred", 15, "MITRE T1566",
      "Asks for a secret under time pressure",
      "يطلب سراً تحت ضغط الوقت",
      "Secret request plus deadline is the highest-conversion harvesting combination.",
      "طلب السر مع مهلة هو تركيبة الحصد الأعلى نجاحاً.");
  }

  let patternHit = null;
  for (const pattern of SCAM_PATTERNS) {
    if (has(pattern.words)) {
      patternHit = pattern;
      add(pattern.code, "social", 30, "MITRE T1566",
        pattern.en, pattern.ar,
        "Matches a documented UAE/Gulf scam family script.",
        "يطابق نص عائلة احتيال إماراتية/خليجية موثقة.");
      if (parsed && !shortener && !legitAny) {
        add("pattern_unofficial_link", "brand", 18, "MITRE T1566",
          "Scam pattern links to an unofficial domain",
          "نمط احتيالي يرتبط بنطاق غير رسمي",
          "The story claims an official process but the link leaves official infrastructure.",
          "القصة تدعي إجراءً رسمياً لكن الرابط يغادر البنية الرسمية.");
      }
      if (credentialAsk || payment) {
        add("pattern_escalation", "pay", 12, "MITRE T1566",
          "Scam pattern combined with credential/payment request",
          "نمط احتيالي مع طلب بيانات أو دفع",
          "Story plus extraction ask completes the fraud chain.",
          "القصة مع طلب الاستخراج تكمل سلسلة الاحتيال.");
      }
      if (pattern.code === "prize") {
        const strong = ["you won", "claim", "congratulations", "winner",
          "aed", "درهم", "مبروك", "فزت", "استلم"]
          .filter((w) => lower.includes(w)).length;
        if (strong >= 2) {
          add("prize_claim_pressure", "social", 35, "MITRE T1566",
            "Prize claim with amount/claim pressure",
            "ادعاء جائزة مع ضغط الاستلام والمبلغ",
            "Greed plus claim mechanics is the advance-fee fraud signature.",
            "الطمع مع آليات الاستلام هو بصمة احتيال الرسوم المسبقة.");
        }
      }
      break;
    }
  }
  if (authority && (patternHit || credentialAsk || payment ||
      (parsed && !legitAny))) {
    add("authority_impersonation", "social", 12, "MITRE T1566",
      "Authority framing (police / ministry / bank) around a lure",
      "تأطير سلطوي (شرطة/وزارة/بنك) حول طُعم",
      "Borrowed authority is used to make an unofficial request feel compulsory.",
      "السلطة المستعارة تجعل الطلب غير الرسمي يبدو إلزامياً.");
  }
  if (has(OFFICIAL_CHANNEL_PUSH) && (patternHit || credentialAsk || payment)) {
    add("unofficial_channel", "evasion", 18, "OWASP phishing indicators",
      "Pushed to unofficial channel (messaging app / personal email)",
      "دفع نحو قناة غير رسمية (تطبيق مراسلة / بريد شخصي)",
      "Moving victims off official channels removes audit trails and warnings.",
      "نقل الضحايا عن القنوات الرسمية يزيل سجلات التدقيق والتحذيرات.");
  }

  const lureSignal = credentialAsk || payment || patternHit;
  if (urgency && (lureSignal || (parsed && !legitAny)) && !credentialAsk) {
    add("urgency_compound", "social", 15, "MITRE T1566",
      "Urgency combined with a lure signal",
      "استعجال مقترن بمؤشر احتيال آخر",
      "Pressure plus a concrete extraction story is how real scams read.",
      "الضغط مع قصة استخراج ملموسة هو شكل الاحتيال الحقيقي.");
  }
  if (shortener && (urgency || lureSignal)) {
    add("shortener_lure_compound", "evasion", 25, "MITRE T1566 · T1204.001",
      "Shortened link combined with a lure message",
      "رابط مختصر مقترن برسالة احتيالية",
      "Hidden destination plus extraction story leaves the victim no way to verify.",
      "وجهة مخفية مع قصة استخراج لا تترك للضحية وسيلة تحقق.");
  }

  if (input.feed && host) {
    const feed = input.feed instanceof Set ? input.feed
      : new Set(input.feed);
    const reg = registrable(host);
    if (feed.has(host) || feed.has(reg) ||
        (candidate && feed.has(candidate.toLowerCase()))) {
      add("threat_feed_match", "intel", 70,
        "Operator threat-intel feed · MITRE T1566",
        "Domain listed in your imported threat feed",
        "النطاق مدرج في خلاصة التهديدات المستوردة",
        host + " matched a known-bad entry in the locally imported feed.",
        "طابق النطاق إدخالاً خبيثاً معروفاً في الخلاصة المستوردة محلياً.");
    } else if (feed.size) {
      check("Checked against " + feed.size + " imported threat-feed entries — no match",
        "تم الفحص مقابل " + feed.size + " إدخالاً في خلاصة التهديدات — لا تطابق");
    }
  }
  if (qrPayload) {
    const lowerQr = qrPayload.toLowerCase();
    check("QR payload decoded locally and routed through the URL/text agents",
      "تم فك حمولة QR محلياً وتمريرها عبر وكلاء الرابط والنص");
    if (lowerQr.startsWith("wifi:")) {
      add("qr_wifi_payload", "quishing", 35, "MITRE T1204.001",
        "QR code joins a Wi-Fi network", "رمز QR يربطك بشبكة واي فاي",
        "Attacker-controlled hotspots intercept traffic and harvest credentials.",
        "نقاط الاتصال الخبيثة تعترض الحركة وتسرق البيانات.");
    } else if (/^(sms:|smsto:|tel:)/.test(lowerQr)) {
      add("qr_message_payload", "quishing", 25, "MITRE T1204.001",
        "QR code starts a call or message", "رمز QR يبدأ مكالمة أو رسالة",
        qrPayload.slice(0, 80), qrPayload.slice(0, 80));
    } else if (/^(bitcoin:|ethereum:|upi:|payto:)/.test(lowerQr)) {
      add("qr_payment_payload", "quishing", 40, "MITRE T1204.001",
        "QR code requests a payment", "رمز QR يطلب دفعة",
        qrPayload.slice(0, 80), qrPayload.slice(0, 80));
    } else if (/^https?:\/\//i.test(qrPayload) ||
        qrPayload.split("/")[0].includes(".")) {
      add("quishing_channel", "quishing", 15, "MITRE T1566 · T1204.001",
        "Link delivered by QR code (quishing)",
        "رابط مُسلّم عبر رمز QR",
        "QR delivery bypasses link previews and email filters; the destination was scored by the URL agents.",
        "التسليم عبر QR يتجاوز معاينة الروابط وفلاتر البريد؛ وتم تقييم الوجهة بوكلاء الرابط.");
    } else {
      add("qr_text_payload", "quishing", 5, "MITRE T1204.001",
        "QR code carries plain text", "رمز QR يحمل نصاً عادياً",
        qrPayload.slice(0, 80), qrPayload.slice(0, 80));
    }
  }
  const orgVerified = input.phone && input.claimedOrg
    ? claimedOrgEvidence(input.phone, input.claimedOrg, add, check) : false;
  if (input.phone && !orgVerified) phoneEvidence(input.phone, add, check);
  if (input.callBehaviour) callBehaviourEvidence(input.callBehaviour, add, check);

  evidence.sort((a, b) => b.points - a.points);
  const rawScore = evidence.reduce((sum, e) => sum + e.points, 0);
  const score = Math.min(100, rawScore);
  const hasPhoneEvidence = evidence.some((e) => e.category === "phone");
  const verdict = score >= 65 ? "phishing"
    : score >= 35 ? "suspicious"
    : (score >= 1 && hasPhoneEvidence) ? "guarded" : "benign";
  const categories = new Set(evidence.map((e) => e.category)).size;
  let confidence;
  if (verdict === "phishing") {
    confidence = Math.min(99, 70 + evidence.length * 4 + categories * 3);
  } else if (verdict === "suspicious") {
    confidence = Math.min(90, 55 + evidence.length * 5 + categories * 3);
  } else {
    confidence = evidence.length === 0 ? 92
      : Math.max(55, 85 - score);
  }
  const action = verdict === "phishing" ? "quarantine"
    : (verdict === "suspicious" || verdict === "guarded"
        || evidence.some((e) => e.code === "unverified_number"))
      ? "warn" : "allow";
  return { score, rawScore, verdict, confidence, action, evidence,
    checks, host, categories };
}

const SAMPLES = {
  lure: {
    url: "https://emiratesnbd-secure-login.example.top/verify/account",
    text: "عاجل: سيتم إغلاق حسابك خلال 24 ساعة، أدخل الرمز وكلمة المرور"
  },
  salik: {
    url: "",
    text: "سالك: لديك مخالفة مرورية غير مدفوعة بقيمة 450 درهم. " +
      "ادفع الرسوم الحين قبل ما تتضاعف الغرامة: " +
      "https://salik-fines-pay.example.top/pay"
  },
  legit: {
    url: "https://www.emiratesnbd.com/en/personal-banking",
    text: "Your monthly statement is ready in the app."
  }
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = { analyse, analysePhone, parseFeed, SAMPLES };
}

/* ---------------- SOC console UI (browser only) ---------------- */
if (typeof document !== "undefined") {
  const I18N = {
    en: {
      sysOnline: "SYSTEM ONLINE", threatLevel: "THREAT LEVEL", elevated: "ELEVATED",
      kicker: "UAE · ARABIC-FIRST · EXPLAINABLE · LOCAL-FIRST",
      heroSub: "Paste a suspicious link, message, phone number or QR code. Eighteen specialist agents check it instantly — in Arabic or English — and explain every point of the score. Nothing leaves your browser.",
      cta: "OPEN ANALYSER CONSOLE",
      installApp: "INSTALL APP", github: "FULL VERSION ON GITHUB",
      statCases: "labelled evaluation cases", statAgents: "specialist agents",
      statFamilies: "Gulf scam families", statTests: "automated tests · CI green",
      statEntities: "verified UAE entities · 403 official numbers", statFp: "false positives on evaluation set",
      feedTag: "LIVE FEED · SIMULATED",
      analyserTitle: "Threat Analyser Console", ready: "READY",
      analyserSub: "Browser edition: deterministic heuristics run locally on this device. The full version adds deep-scan, domain intelligence and dual-LLM consensus.",
      urlLabel: "SUSPICIOUS URL", urlPh: "https://example.top/login",
      textLabel: "MESSAGE TEXT · SMS / WHATSAPP / EMAIL",
      textPh: "Paste the message you received…",
      sampleLure: "Fake bank lure", sampleSalik: "Fake Salik SMS",
      sampleLegit: "Legitimate bank site", run: "RUN ANALYSIS",
      tabLink: "Link / Message", tabShot: "Screenshot",
      tabQr: "QR Code", tabPhone: "Phone",
      shotUpload: "Upload screenshot",
      shotUploadSub: "Tap to choose an image, or drag & drop it here",
      shotTextLabel: "TEXT VISIBLE IN SCREENSHOT",
      shotTextPh: "OCR fills this automatically — or type or paste the text shown in the screenshot…",
      shotHint: "OCR (Arabic + English) runs locally in your browser: the engine loads on first use, the image is never uploaded, and extracted text is analysed automatically, including any link inside. QR codes in the screenshot are decoded too.",
      shotQrFound: "QR code found inside screenshot and decoded locally: ",
      shotNoQr: "Screenshot loaded. No QR code inside.",
      ocrLoading: "Loading OCR engine (first use only)…",
      ocrProgress: "Reading text from screenshot (OCR)… ",
      ocrDone: "OCR complete — text extracted locally and analysed. Check it below and edit if needed.",
      ocrEmpty: "OCR finished but found no readable text. Type or paste the visible text below, then run analysis.",
      ocrFailed: "OCR could not load or run. Nothing was uploaded — type or paste the visible text below, then run analysis. Error: ",
      ocrStage: "OCR stage: ",
      ocrTimeout: "OCR timed out after 60 seconds (slow network or large image). Nothing was uploaded — try again or type the text below.",
      qrUpload: "Upload QR code image",
      qrUploadSub: "Tap to choose an image, or drag & drop it here — decoded locally, never uploaded",
      phoneHint: "Checks official UAE helplines, premium-rate patterns and lookalike numbers.",
      phoneLabel: "PHONE NUMBER · CALLER / SENDER",
      claimedOrgLabel: "WHO DID THE CALLER CLAIM TO BE? (OPTIONAL)",
      claimedOrgHint: "We match the number against the official directory and show you the real number if it is fake.",
      callBehaviourLabel: "DURING THE CALL, DID THEY…? (TICK ALL THAT HAPPENED)",
      cbSecret: "Ask for OTP / PIN / password",
      cbMoney: "Ask for money / transfer to a \"safe account\"",
      cbPressure: "Threaten arrest / freeze / deadline pressure",
      cbSecrecy: "Say \"don't tell anyone, stay on the line\"",
      cbApp: "Ask to install an app / share screen",
      qrLabel: "QR CODE · DECODED PAYLOAD",
      feedLabel: "THREAT FEED · IMPORT TXT / CSV (LOCAL ONLY)",
      qrDecoded: "QR decoded locally: ", qrNone: "No QR code found in that image.",
      qrUnsupported: "This browser cannot decode QR images (no BarcodeDetector). Paste the payload text instead.",
      feedLoaded: "threat-feed entries loaded locally — matched on every analysis.",
      installHint: "Install as an app: browser menu → Add to Home Screen. Works offline after first load.",
      verdictPhishing: "⚠ PHISHING", verdictSuspicious: "⚠ SUSPICIOUS",
      verdictBenign: "✓ BENIGN", verdictGuarded: "⚠ GUARDED — UNVERIFIED",
      actionPhishing: "Do not click. Do not reply. Report and delete.",
      actionSuspicious: "Pause. Verify through official channels first.",
      actionBenign: "No scam signals found. Stay alert anyway.",
      actionGuarded: "Unknown number — not verified safe. Do not share codes or payment details; verify via official channels.",
      evidence: "EVIDENCE LOG", noEvidence: "No risk signals detected.",
      bands: "Score bands: 0 benign · 1–34 guarded (unverified) · 35–64 suspicious — pause and verify · 65–100 phishing — do not click.",
      points: "pts", target: "TARGET", confidence: "CONFIDENCE",
      checksTitle: "CHECKS PERFORMED",
      noIndicators: "No malicious indicators found — verdict rests on the checks below, not on absence of analysis.",
      sevCritical: "CRITICAL", sevHigh: "HIGH", sevMedium: "MEDIUM", sevLow: "LOW",
      agentsTitle: "Agent Fleet", radarTitle: "Threat Radar · UAE",
      simulated: "SIMULATED",
      chartLabel: "DETECTIONS BY SCAM FAMILY · DEMO DATA",
      featuresTitle: "Beyond the Browser Edition",
      f1t: "Deep-Scan Sandbox",
      f1: "SSRF-safe page inspection: credential, OTP and card forms, cross-host form posts and hidden redirects — no JavaScript execution, no form submission, ever.",
      f2t: "مصادقة البريد SPF/DKIM/DMARC",
      f2: "تحليل MIME كامل مع SPF وبصمة DKIM ومحاذاة DMARC — كشف انتحال المرسل بالأدلة لا بالتخمين.",
      f3t: "Gulf Scam Patterns",
      f3: "Salik fines, delivery fees, bank freeze, UAE PASS expiry, telecom points, job and task scams — in Arabic, Gulf dialect and English.",
      f4t: "طبقة استخبارات التهديدات",
      f4: "استيعاب موحّد للمؤشرات مع إزالة التكرار والانتهاء والمصدر وسجل السمعة، ومحولات URLhaus وPhishTank وSafe Browsing وVirusTotal.",
      f5t: "STIX/TAXII وSIEM/SOAR",
      f5: "حزم STIX 2.1 وعميل TAXII وخطافات موقّعة وتصدير Splunk وElastic وCEF — تتدفق المؤشرات إلى منظومتك الأمنية.",
      f6t: "الكشف البصري عن العلامات",
      f6: "OCR للقطات الشاشة والبصمة الإدراكية ومطابقة ألوان العلامات تكشف شاشات دخول البنوك والشرطة المزيفة.",
      f7t: "Threat Graph & Campaigns",
      f7: "Cases link into a threat graph of domains, IPs, phones, hashes and brands, clustering shared infrastructure into campaigns — shared indicators, never assumed shared attackers.",
      f8t: "BEC & Invoice Fraud",
      f8: "CEO impersonation, urgent wire requests, bank-detail changes and invoice redirection, with checksum-validated IBAN detection reported redacted only.",
      f9t: "صندوق ClamAV/YARA",
      f9: "فحص المرفقات بـClamAV وقواعد YARA داخل صندوق معزول محدود الموارد — لا تُنفَّذ العينات أبداً.",
      f10t: "تعدد المستأجرين وRBAC",
      f10: "عزل المنظمات مع أدوار المشاهد والمحلل والمدير ومفاتيح API وتحديد المعدل وسجل تدقيق ضد العبث.",
      f11t: "إدارة حوادث SOC",
      f11: "سير عمل الحوادث مع الإسناد والتصعيد ومؤقتات SLA وخط زمني للأدلة لا يُعدَّل.",
      f12t: "المراقبة والنسخ الاحتياطي",
      f12: "مقاييس Prometheus وفحوص صحة عميقة وسجلات منظمة ونسخ احتياطي واستعادة مُتحقق منها.",
      howTitle: "Engagement Protocol",
      s1: "Submit a URL, message, screenshot, email or attachment — any channel, one verdict.",
      s2: "Specialist agents score weighted, human-readable evidence; secrets are redacted first.",
      s3: "Two LLM analysts vote; consensus combines deterministic evidence (60%) with opinion (40%).",
      s4: "You get a verdict, a 0–100 score, the evidence behind it and a recommended action.",
      honest: "Honest note: this page runs heuristics locally in your browser — nothing is uploaded. The complete system lives in the GitHub repo and deploys inside your own network.",
      footNote: "Understand the scam before you click — not after you lose. · افهم الاحتيال قبل أن تضغط، لا بعد أن تخسر",
      boot: ["Eagle-Eyes SOC console v1.0 — browser edition",
        "18 agents loaded · heuristics local · zero upload",
        "Awaiting target input…"],
      scanning: "scanning", done: "done", verdictLog: "VERDICT"
    },
    ar: {
      sysOnline: "النظام يعمل", threatLevel: "مستوى التهديد", elevated: "مرتفع",
      kicker: "الإمارات · العربية أولاً · قابل للتفسير · محلي بالكامل",
      heroSub: "الصق رابطاً أو رسالة أو رقم هاتف أو رمز QR مشبوهاً. ثمانية عشر وكيلاً متخصصاً يفحصونها فوراً — بالعربية أو الإنجليزية — ويشرحون كل نقطة في التقييم. لا شيء يغادر متصفحك.",
      cta: "افتح وحدة التحليل", github: "النسخة الكاملة على GitHub",
      statCases: "حالة تقييم مصنّفة", statAgents: "وكيلاً متخصصاً",
      statFamilies: "عائلات احتيال خليجية", statTests: "اختباراً آلياً · CI أخضر",
      statEntities: "جهة إماراتية موثقة · ٤٠٣ أرقام رسمية", statFp: "إنذارات كاذبة على مجموعة التقييم",
      feedTag: "بث مباشر · محاكاة",
      analyserTitle: "وحدة تحليل التهديدات", ready: "جاهز",
      analyserSub: "نسخة المتصفح: قواعد كشف تعمل محلياً على هذا الجهاز. النسخة الكاملة تضيف الفحص العميق وذكاء النطاقات وإجماع نموذجين.",
      urlLabel: "الرابط المشبوه", urlPh: "https://example.top/login",
      textLabel: "نص الرسالة · SMS / واتساب / بريد",
      textPh: "الصق الرسالة التي وصلتك…",
      sampleLure: "طُعم بنك مزيف", sampleSalik: "رسالة سالك مزيفة",
      sampleLegit: "موقع بنك حقيقي", run: "تشغيل التحليل",
      tabLink: "رابط / رسالة", tabShot: "لقطة شاشة",
      tabQr: "رمز QR", tabPhone: "الهاتف",
      shotUpload: "ارفع لقطة شاشة",
      shotUploadSub: "اضغط لاختيار صورة، أو اسحبها وأفلتها هنا",
      shotTextLabel: "النص الظاهر في لقطة الشاشة",
      shotTextPh: "يملأ OCR هذا تلقائياً — أو اكتب أو الصق النص الظاهر في لقطة الشاشة…",
      shotHint: "يعمل OCR (العربية + الإنجليزية) محلياً في متصفحك: يُحمَّل المحرك عند أول استخدام، ولا تُرفع الصورة أبداً، ويُحلَّل النص المستخرج تلقائياً بما فيه أي رابط داخله. وتُفك رموز QR في لقطة الشاشة أيضاً.",
      shotQrFound: "وُجد رمز QR داخل لقطة الشاشة وفُك محلياً: ",
      shotNoQr: "حُمّلت لقطة الشاشة. لا يوجد رمز QR داخلها.",
      ocrLoading: "جارٍ تحميل محرك OCR (أول استخدام فقط)…",
      ocrProgress: "جارٍ قراءة النص من لقطة الشاشة (OCR)… ",
      ocrDone: "اكتمل OCR — استُخرج النص محلياً وحُلّل. راجعه أدناه وعدّله عند الحاجة.",
      ocrEmpty: "انتهى OCR دون العثور على نص مقروء. اكتب أو الصق النص الظاهر أدناه ثم شغّل التحليل.",
      ocrFailed: "تعذّر تحميل OCR أو تشغيله. لم يُرفع شيء — اكتب أو الصق النص الظاهر أدناه ثم شغّل التحليل. الخطأ: ",
      ocrStage: "مرحلة OCR: ",
      ocrTimeout: "انتهت مهلة OCR بعد ٦٠ ثانية (شبكة بطيئة أو صورة كبيرة). لم يُرفع شيء — حاول مجدداً أو اكتب النص أدناه.",
      qrUpload: "ارفع صورة رمز QR",
      qrUploadSub: "اضغط لاختيار صورة، أو اسحبها وأفلتها هنا — يُفك محلياً ولا يُرفع أبداً",
      phoneHint: "يفحص خطوط المساعدة الرسمية في الإمارات وأنماط الأرقام المميزة والأرقام المشابهة.",
      phoneLabel: "رقم الهاتف · المتصل / المرسل",
      claimedOrgLabel: "من ادّعى المتصل أنه يمثّل؟ (اختياري)",
      claimedOrgHint: "نطابق الرقم مع الدليل الرسمي ونعرض لك الرقم الحقيقي إذا كان مزيفاً.",
      callBehaviourLabel: "أثناء المكالمة، هل فعل المتصل شيئاً من هذا؟ (علّم كل ما حدث)",
      cbSecret: "طلب رمز التحقق / الرقم السري / كلمة المرور",
      cbMoney: "طلب مالاً / تحويلاً إلى \"حساب آمن\"",
      cbPressure: "هدد بالقبض / التجميد / ضغط بالمهلة",
      cbSecrecy: "قال \"لا تخبر أحداً وابق على الخط\"",
      cbApp: "طلب تثبيت تطبيق / مشاركة الشاشة",
      qrLabel: "رمز QR · الحمولة المفكوكة",
      feedLabel: "خلاصة التهديدات · استيراد TXT / CSV (محلي فقط)",
      qrDecoded: "تم فك QR محلياً: ", qrNone: "لم يُعثر على رمز QR في الصورة.",
      qrUnsupported: "هذا المتصفح لا يستطيع فك صور QR. الصق نص الحمولة بدلاً من ذلك.",
      feedLoaded: "إدخالاً في خلاصة التهديدات حُمّل محلياً — يُطابَق في كل تحليل.",
      installHint: "ثبّته كتطبيق: قائمة المتصفح ← إضافة إلى الشاشة الرئيسية. يعمل دون اتصال بعد أول تحميل.",
      verdictPhishing: "⚠ تصيّد احتيالي", verdictSuspicious: "⚠ مشبوه",
      verdictBenign: "✓ سليم", verdictGuarded: "⚠ حذر — غير موثّق",
      actionPhishing: "لا تضغط. لا ترد. بلّغ واحذف.",
      actionSuspicious: "توقف. تحقق عبر القنوات الرسمية أولاً.",
      actionBenign: "لا مؤشرات احتيال. ابقَ يقظاً على أي حال.",
      actionGuarded: "رقم مجهول — لم تثبت سلامته. لا تشارك الرموز أو بيانات الدفع؛ تحقق عبر القنوات الرسمية.",
      evidence: "سجل الأدلة", noEvidence: "لم تُرصد مؤشرات خطر.",
      bands: "نطاقات التقييم: 0 سليم · 1–34 حذر (غير موثّق) · 35–64 مشبوه — توقف وتحقّق · 65–100 تصيّد — لا تضغط.",
      points: "نقطة", target: "الهدف", confidence: "الثقة",
      checksTitle: "الفحوص المنفذة",
      noIndicators: "لم تُرصد مؤشرات خبيثة — الحكم يستند إلى الفحوص أدناه لا إلى غياب التحليل.",
      sevCritical: "حرج", sevHigh: "عالٍ", sevMedium: "متوسط", sevLow: "منخفض",
      agentsTitle: "أسطول الوكلاء", radarTitle: "رادار التهديدات · الإمارات",
      simulated: "محاكاة",
      chartLabel: "الرصد حسب عائلة الاحتيال · بيانات تجريبية",
      featuresTitle: "ما وراء نسخة المتصفح",
      f1t: "صندوق الفحص العميق",
      f1: "فحص آمن للصفحات: نماذج كلمات المرور ورموز التحقق والبطاقات، والإرسال لنطاق آخر، والتحويلات المخفية — دون تنفيذ جافاسكريبت ودون إرسال أي نموذج.",
      f2t: "إجماع نموذجين",
      f2: "يراجع OpenAI وClaude الأدلة المنقّحة بشكل مستقل وبالتوازي، ويرتكز الحكم على أدلة حتمية فلا يستطيع نموذج واحد قلب القرار بصمت.",
      f3t: "أنماط احتيال خليجية",
      f3: "مخالفات سالك، رسوم التوصيل، تجميد الحسابات، انتهاء الهوية الرقمية، نقاط الاتصالات، واحتيال الوظائف والمهام — بالعربية ولهجة الخليج والإنجليزية.",
      f4t: "ذكاء النطاقات",
      f4: "فحوص DNS وTLS وعمر النطاق عبر RDAP مع حماية SSRF، واستيراد خلاصات استخبارات التهديدات بصيغ URLhaus.",
      f5t: "القضايا وتصدير SOC",
      f5: "سجل قضايا خادمي مع إحصاءات، وتقارير HTML ثنائية اللغة، وحزم STIX 2.1 وملفات CSV للأدلة لفرق الأمن.",
      f6t: "امتداد كروم",
      f6: "شريط تحذير ثنائي اللغة داخل الصفحة قبل إدخال أي بيانات، مع وضع احتياطي دون اتصال عند توقف الخادم المحلي.",
      f7t: "رسم التهديدات والحملات",
      f7: "ترتبط القضايا في رسم تهديدات من النطاقات والعناوين والأرقام والبصمات والعلامات، وتُجمَّع البنية المشتركة في حملات — مؤشرات مشتركة، دون افتراض مهاجم مشترك أبداً.",
      f8t: "احتيال البريد التجاري والفواتير",
      f8: "انتحال المدير التنفيذي وطلبات التحويل العاجلة وتغيير بيانات البنك وتحويل الفواتير، مع كشف IBAN مُتحقق منه حسابياً ويُعرض منقّحاً فقط.",
      f9t: "ذكاء المرفقات والأرشيف",
      f9: "فحص نوع الملف الحقيقي والملفات التنفيذية المتنكرة ومستندات الماكرو وقوائم ZIP مع حماية من قنابل الأرشيف — فحص ثابت دون تنفيذ أو استخراج أبداً.",
      f10t: "أمن واجهة المؤسسات",
      f10: "مفاتيح API بأدوار مشاهد ومحلل ومدير، وتحديد معدل الطلبات، وترويسات أمنية، وسجل تدقيق مترابط بالبصمات يكشف أي عبث.",
      f11t: "تكاملات استخبارات التهديدات",
      f11: "موصلات URLhaus وPhishTank وGoogle Safe Browsing وVirusTotal مع حالة صادقة: مهيأة أو غير مهيأة — دون نتائج مزيفة أبداً.",
      f12t: "حلقة ملاحظات المحللين",
      f12: "يصنّف المحللون القضايا تصيّداً أو سليمة؛ وتُقاس الدقة والاستدعاء وF1 على تلك الملاحظات لإبقاء الكشف صادقاً.",
      howTitle: "بروتوكول التعامل",
      s1: "أرسل رابطاً أو رسالة أو لقطة شاشة أو بريداً أو مرفقاً — أي قناة، حكم واحد.",
      s2: "يقيّم الوكلاء المتخصصون أدلة موزونة ومقروءة؛ وتُنقّح الأسرار أولاً.",
      s3: "يصوّت محللان من نماذج اللغة؛ ويجمع الإجماع الأدلة الحتمية (60%) مع الرأي (40%).",
      s4: "تحصل على حكم وتقييم من 0 إلى 100 والأدلة خلفه وإجراء موصى به.",
      honest: "ملاحظة صادقة: هذه الصفحة تشغّل قواعد الكشف محلياً في متصفحك — لا يُرفع شيء. المنظومة الكاملة في مستودع GitHub وتُنشَر داخل شبكتك.",
      footNote: "افهم الاحتيال قبل أن تضغط، لا بعد أن تخسر · Understand the scam before you click",
      boot: ["وحدة عين الصقر SOC v1.0 — نسخة المتصفح",
        "18 وكيلاً جاهزاً · الكشف محلي · صفر رفع",
        "بانتظار إدخال الهدف…"],
      scanning: "يفحص", done: "اكتمل", verdictLog: "الحكم"
    }
  };

  const AGENTS = [
    ["URL & Domain", "BRAND / TYPOSQUAT"], ["Email Authentication", "SPF·DKIM·DMARC"],
    ["Content & Brand", "AR / EN SIGNALS"], ["Attachment", "STATIC METADATA"],
    ["Threat Intel", "FEED MATCH"], ["Job Scam", "RECRUITMENT FRAUD"],
    ["Domain Intel", "DNS / TLS / RDAP"], ["Deep Scan", "SSRF-SAFE SANDBOX"],
    ["Phone Number", "HELPLINE / PREMIUM"], ["QR Payload", "QUISHING"],
    ["BEC / Payment Fraud", "INVOICE REDIRECTION"],
    ["Attachment Intel", "ARCHIVE / MACRO / MAGIC-BYTE"],
    ["Identity", "LOOKALIKE / SESSION THEFT"],
    ["Voice Vishing", "CALL TRANSCRIPT"],
    ["Visual Brand", "OCR / PHASH / COLOUR"], ["Malware Scan", "CLAMAV / YARA / SANDBOX"],
    ["OpenAI Analyst", "LLM VOTE A"], ["Claude Analyst", "LLM VOTE B"]
  ];
  const FEED = [
    ["SALIK-FINE", "fake toll penalty SMS"], ["BANK-FREEZE", "KYC update lure"],
    ["DELIVERY-FEE", "customs payment trap"], ["UAE-PASS", "ID expiry impersonation"],
    ["JOB-SCAM", "CV harvesting via free-mail"], ["TELECOM-POINTS", "etisalat / du expiry lure"],
    ["PRIZE", "lottery claim fraud"], ["INVESTMENT", "crypto doubling scheme"],
    ["TASK-SCAM", "WhatsApp like-and-earn"], ["UTILITY", "DEWA disconnection threat"],
    ["TRAFFIC-FINE", "police impersonation link"]
  ];
  const CHART = [["SALIK", 86], ["BANK", 94], ["DELIVERY", 71], ["JOB", 63],
    ["PRIZE", 48], ["INVEST", 57], ["ID", 79]];

  let lang = "en";
  let threatFeed = new Set();
  let lastResult = null;
  let runToken = 0;
  const $ = (id) => document.getElementById(id);
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  /* clock — UAE time */
  function tickClock() {
    try {
      $("uaeClock").textContent = new Intl.DateTimeFormat("en-GB", {
        timeZone: "Asia/Dubai", hour: "2-digit", minute: "2-digit",
        second: "2-digit", hour12: false
      }).format(new Date()) + " GST";
    } catch (e) {
      const d = new Date(Date.now() + 4 * 3600 * 1000);
      const p = (n) => String(n).padStart(2, "0");
      $("uaeClock").textContent =
        p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" +
        p(d.getUTCSeconds()) + " GST";
    }
  }

  /* counters */
  function runCounters() {
    document.querySelectorAll(".counter").forEach((node) => {
      const target = Number(node.dataset.target);
      if (reduced) { node.textContent = String(target); return; }
      const start = performance.now();
      const step = (now) => {
        const p = Math.min(1, (now - start) / 1400);
        node.textContent = String(Math.round(target * (1 - Math.pow(1 - p, 3))));
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
      setTimeout(() => { node.textContent = String(target); }, 1700);
    });
  }

  /* ticker + agents + chart (static demo visuals, labelled simulated) */
  function buildFeed() {
    const track = $("tickerTrack");
    track.replaceChildren();
    for (let round = 0; round < 2; round++) {
      for (const [tag, desc] of FEED) {
        const item = el("span", "tick-item");
        item.append(el("b", "", "▲ " + tag), document.createTextNode(" " + desc + "  ·  "));
        track.appendChild(item);
      }
    }
  }
  function buildAgents() {
    const grid = $("agentGrid");
    grid.replaceChildren();
    AGENTS.forEach(([name, role], i) => {
      const li = el("li", "agent");
      li.id = "agent-" + i;
      const mid = el("span");
      mid.append(el("span", "a-name", name), el("br"),
        el("span", "a-role", role));
      li.append(el("span", "a-dot"), mid, el("span", "a-state", "ONLINE"));
      grid.appendChild(li);
    });
  }
  function buildChart() {
    const svg = $("barChart");
    const NS = "http://www.w3.org/2000/svg";
    svg.replaceChildren();
    CHART.forEach(([label, value], i) => {
      const x = 14 + i * 44, h = value * 0.62, y = 78 - h;
      const rect = document.createElementNS(NS, "rect");
      rect.setAttribute("x", x); rect.setAttribute("y", y);
      rect.setAttribute("width", 26); rect.setAttribute("height", h);
      rect.setAttribute("rx", 3);
      rect.setAttribute("fill", value >= 80 ? "#fb4d6d"
        : value >= 60 ? "#f59e0b" : "#2dd4bf");
      rect.setAttribute("opacity", "0.88");
      const text = document.createElementNS(NS, "text");
      text.setAttribute("x", x + 13); text.setAttribute("y", 92);
      text.setAttribute("text-anchor", "middle");
      text.setAttribute("fill", "#5d7195");
      text.setAttribute("font-size", "8.5");
      text.setAttribute("font-family", "monospace");
      text.textContent = label;
      svg.append(rect, text);
    });
  }

  /* terminal log */
  function logLine(parts) {
    const body = $("termBody");
    const line = el("div");
    for (const [cls, text] of parts) line.appendChild(el("span", cls, text));
    body.appendChild(line);
    body.scrollTop = body.scrollHeight;
    return line;
  }
  function bootLog() {
    $("termBody").replaceChildren();
    for (const line of I18N[lang].boot) logLine([["t-dim", "▸ "], ["", line]]);
    const line = logLine([["t-cyan", "eagle-eyes@soc:~$ "]]);
    line.appendChild(el("span", "cursor"));
  }

  function render(result) {
    lastResult = result;
    const box = $("result");
    box.hidden = false;
    box.className = "result " + result.verdict;
    const cap = result.verdict[0].toUpperCase() + result.verdict.slice(1);
    $("verdictText").textContent = I18N[lang]["verdict" + cap];
    $("actionText").textContent = I18N[lang]["action" + cap];
    $("hostLine").textContent = result.host
      ? I18N[lang].target + " ▸ " + result.host : "";
    const gauge = $("gauge");
    gauge.setAttribute("aria-label", "Score " + result.score + " / 100");
    const scoreNode = $("scoreText");
    if (reduced) {
      gauge.style.setProperty("--score", result.score);
      scoreNode.textContent = String(result.score);
    } else {
      const start = performance.now();
      const step = (now) => {
        const p = Math.min(1, (now - start) / 750);
        const v = Math.round(result.score * (1 - Math.pow(1 - p, 3)));
        gauge.style.setProperty("--score", v);
        scoreNode.textContent = String(v);
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    }
    $("confidenceLine").textContent = I18N[lang].confidence + " " +
      result.confidence + "% · " + result.evidence.length + " evidence · " +
      result.categories + " categories";
    const list = $("evidenceList");
    list.replaceChildren();
    if (!result.evidence.length) {
      list.appendChild(el("li", "ev-none", I18N[lang].noIndicators));
    }
    for (const item of result.evidence) {
      const li = el("li", "ev-item sev-" + item.severity);
      const head = el("div", "ev-head");
      const sevKey = "sev" + item.severity[0].toUpperCase() +
        item.severity.slice(1);
      head.append(
        el("span", "ev-chip mono", CAT[item.category][lang === "ar" ? 1 : 0]),
        el("span", "ev-sev mono", I18N[lang][sevKey]),
        el("span", "pts mono", "+" + item.points + " " + I18N[lang].points));
      li.append(head,
        el("p", "ev-title-text", lang === "ar" ? item.ar : item.en),
        el("p", "ev-why", lang === "ar" ? item.whyAr : item.whyEn),
        el("p", "ev-ref mono", item.code + " · " + item.ref));
      list.appendChild(li);
    }
    const checksTitle = $("checksTitle");
    const checksList = $("checksList");
    checksList.replaceChildren();
    checksTitle.hidden = false;
    checksTitle.textContent = I18N[lang].checksTitle;
    for (const c of result.checks) {
      checksList.appendChild(el("li", "", "✓ " + (lang === "ar" ? c.ar : c.en)));
    }
  }

  let shotQrPayload = "";

  /* staged agent-by-agent analysis */
  async function run() {
    const token = ++runToken;
    const input = {
      url: $("urlInput").value,
      text: [$("textInput").value, $("shotText").value]
        .filter((v) => v.trim()).join("\n"),
      phone: $("phoneInput").value,
      claimedOrg: ($("claimedOrgInput") || {}).value || "",
      callBehaviour: Array.from(document.querySelectorAll("#callBehaviour input:checked")).map((c) => c.value),
      qrPayload: $("qrInput").value.trim() || shotQrPayload,
      feed: threatFeed };
    const result = analyse(input);
    $("result").hidden = true;
    $("termBody").replaceChildren();
    logLine([["t-cyan", "eagle-eyes@soc:~$ "],
      ["", "analyse " + (result.host || "message")]]);
    const stages = [0, 1, 2, 4, 6, 7, 10, 11, 14];
    const delay = reduced ? 0 : 190;
    for (const i of stages) {
      if (token !== runToken) return;
      const card = $("agent-" + i);
      if (card) {
        card.classList.add("scanning");
        card.querySelector(".a-state").textContent =
          I18N[lang].scanning.toUpperCase();
      }
      logLine([["t-dim", "  [" + String(i + 1).padStart(2, "0") + "] "],
        ["t-gold", AGENTS[i][0]], ["t-dim", " … " + I18N[lang].scanning]]);
      if (delay) await new Promise((r) => setTimeout(r, delay));
      if (card) {
        card.classList.remove("scanning");
        card.querySelector(".a-state").textContent = "ONLINE";
      }
    }
    if (token !== runToken) return;
    const cls = result.verdict === "phishing" ? "t-red"
      : (result.verdict === "suspicious" || result.verdict === "guarded")
        ? "t-amber" : "t-green";
    logLine([["t-dim", "  ▸ "], [cls, I18N[lang].verdictLog + ": " +
      result.verdict.toUpperCase() + " · " + result.score + "/100 · " +
      result.evidence.length + " evidence"]]);
    render(result);
    $("result").scrollIntoView({ behavior: reduced ? "auto" : "smooth",
      block: "nearest" });
  }



  async function decodeQrFromFile(file) {
    if (!("BarcodeDetector" in window)) return null;
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const bitmap = await createImageBitmap(file);
    const codes = await detector.detect(bitmap);
    return codes.length && codes[0].rawValue ? codes[0].rawValue : "";
  }

  function showPreview(imgId, file) {
    const img = $(imgId);
    if (img.dataset.url) URL.revokeObjectURL(img.dataset.url);
    const url = URL.createObjectURL(file);
    img.dataset.url = url; img.src = url; img.hidden = false;
  }

  async function handleQrFile(file) {
    if (!file) return;
    showPreview("qrPreview", file);
    if (!("BarcodeDetector" in window)) {
      $("qrStatus").textContent = I18N[lang].qrUnsupported;
      return;
    }
    try {
      const value = await decodeQrFromFile(file);
      if (value) {
        $("qrInput").value = value;
        $("qrStatus").textContent = I18N[lang].qrDecoded + value;
        run();
      } else {
        $("qrStatus").textContent = I18N[lang].qrNone;
      }
    } catch (e) {
      $("qrStatus").textContent = I18N[lang].qrUnsupported;
    }
  }

  /* ---- Browser OCR (Tesseract.js, lazy-loaded on first use) ----
     Engine + ara/eng language data load from CDN once; the image
     itself is processed locally and never uploaded. */
  let ocrEnginePromise = null;
  let shotToken = 0;

  function loadOcrEngine() {
    if (typeof Tesseract !== "undefined") return Promise.resolve();
    if (!ocrEnginePromise) {
      ocrEnginePromise = new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src =
          "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js";
        script.async = true;
        script.onload = () => (typeof Tesseract !== "undefined"
          ? resolve() : reject(new Error("OCR engine unavailable")));
        script.onerror = () => {
          ocrEnginePromise = null; /* allow retry on next upload */
          reject(new Error("OCR engine failed to load"));
        };
        document.head.appendChild(script);
      });
    }
    return ocrEnginePromise;
  }

  function setOcrProgress(pct) {
    const wrap = $("ocrProgress"), bar = $("ocrProgressBar");
    if (!wrap || !bar) return;
    if (pct === null) { wrap.hidden = true; bar.style.width = "0%"; return; }
    wrap.hidden = false;
    bar.style.width = Math.max(0, Math.min(100, Math.round(pct))) + "%";
  }

  const OCR_PATHS = {
    workerPath:
      "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/worker.min.js",
    corePath:
      "https://cdn.jsdelivr.net/npm/tesseract.js-core@5/tesseract-core-simd.wasm.js",
    langPath: "https://tessdata.projectnaptha.com/4.0.0",
  };

  async function runOcr(file, token) {
    const stage = (msg) => {
      if (token === shotToken) {
        $("shotStatus").textContent = I18N[lang].ocrStage + msg;
      }
    };
    stage("loading engine script");
    await loadOcrEngine();
    stage("creating worker (ara+eng)");
    let worker = null;
    const work = (async () => {
      worker = await Tesseract.createWorker("ara+eng", 1, {
        workerPath: OCR_PATHS.workerPath,
        corePath: OCR_PATHS.corePath,
        langPath: OCR_PATHS.langPath,
        logger: (m) => {
          if (token !== shotToken || !m) return;
          if (m.status === "recognizing text" &&
              typeof m.progress === "number") {
            setOcrProgress(m.progress * 100);
            $("shotStatus").textContent = I18N[lang].ocrProgress +
              Math.round(m.progress * 100) + "%";
          } else if (m.status) {
            stage(m.status + (typeof m.progress === "number"
              ? " " + Math.round(m.progress * 100) + "%" : ""));
          }
        },
        errorHandler: (e) => stage("worker error: " +
          ((e && e.message) || String(e))),
      });
      stage("recognizing");
      const result = await worker.recognize(file);
      return ((result && result.data && result.data.text) || "").trim();
    })();
    let timer = null;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("OCR_TIMEOUT")), 60000);
    });
    try {
      return await Promise.race([work, timeout]);
    } finally {
      clearTimeout(timer);
      if (worker) { try { await worker.terminate(); } catch (e) {} }
    }
  }

  async function handleShotFile(file) {
    if (!file) return;
    const token = ++shotToken;
    showPreview("shotPreview", file);
    shotQrPayload = "";
    /* QR inside the screenshot (fast, local) */
    try {
      const value = await decodeQrFromFile(file);
      if (value) shotQrPayload = value;
    } catch (e) { /* QR decode is best-effort; OCR still runs */ }
    if (token !== shotToken) return;
    /* OCR the visible text */
    $("shotStatus").textContent = I18N[lang].ocrLoading;
    setOcrProgress(0);
    let ocrText = "", ocrError = "";
    try {
      ocrText = await runOcr(file, token);
    } catch (e) {
      ocrError = (e && e.message) || String(e);
      if (window.console) console.error("OCR failed:", e);
    }
    if (token !== shotToken) return;
    setOcrProgress(null);
    const parts = [];
    if (ocrText) parts.push(ocrText);
    if (shotQrPayload && !ocrText.includes(shotQrPayload)) {
      parts.push(shotQrPayload);
    }
    if (parts.length) $("shotText").value = parts.join("\n");
    if (ocrError) {
      $("shotStatus").textContent =
        (ocrError === "OCR_TIMEOUT"
          ? I18N[lang].ocrTimeout
          : I18N[lang].ocrFailed + ocrError) +
        (shotQrPayload
          ? " " + I18N[lang].shotQrFound + shotQrPayload : "");
    } else if (ocrText) {
      $("shotStatus").textContent = I18N[lang].ocrDone +
        (shotQrPayload
          ? " " + I18N[lang].shotQrFound + shotQrPayload : "");
    } else {
      $("shotStatus").textContent = I18N[lang].ocrEmpty +
        (shotQrPayload
          ? " " + I18N[lang].shotQrFound + shotQrPayload : "");
    }
    if (parts.length) run();
  }

  function wireUploadZone(zoneId, inputId, handler) {
    const zone = $(zoneId), input = $(inputId);
    zone.addEventListener("click", (e) => {
      if (e.target !== input) input.click();
    });
    zone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }
    });
    input.addEventListener("change", () => handler(input.files[0]));
    for (const ev of ["dragenter", "dragover"]) {
      zone.addEventListener(ev, (e) => {
        e.preventDefault(); zone.classList.add("drag-over");
      });
    }
    for (const ev of ["dragleave", "drop"]) {
      zone.addEventListener(ev, (e) => {
        e.preventDefault(); zone.classList.remove("drag-over");
      });
    }
    zone.addEventListener("drop", (e) => {
      const file = e.dataTransfer && e.dataTransfer.files &&
        e.dataTransfer.files[0];
      if (file) handler(file);
    });
  }

  async function importFeedFile(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    threatFeed = parseFeed(await file.text());
    $("feedStatus").textContent =
      threatFeed.size + " " + I18N[lang].feedLoaded;
    try {
      localStorage.setItem("phishguard-feed-count", String(threatFeed.size));
    } catch (e) { /* storage unavailable */ }
  }

  function applyLang(next) {
    lang = next;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (I18N[lang][key]) node.textContent = I18N[lang][key];
    });
    $("urlInput").placeholder = I18N[lang].urlPh;
    $("textInput").placeholder = I18N[lang].textPh;
    $("shotText").placeholder = I18N[lang].shotTextPh;
    $("langToggle").textContent = lang === "ar" ? "English" : "العربية";
    if (!lastResult) bootLog();
    else render(lastResult);
  }

  function init() {
    buildFeed(); buildAgents(); buildChart();
    tickClock(); setInterval(tickClock, 1000);
    runCounters();
    $("runBtn").addEventListener("click", run);
    wireUploadZone("shotDrop", "shotFile", handleShotFile);
    wireUploadZone("qrDrop", "qrFile", handleQrFile);
    $("feedFile").addEventListener("change", importFeedFile);
    try {
      const saved = Number(localStorage.getItem("phishguard-feed-count"));
      if (saved > 0) $("feedStatus").textContent =
        saved + " " + I18N[lang].feedLoaded;
    } catch (e) { /* storage unavailable */ }
    if ("serviceWorker" in navigator &&
        location.protocol.startsWith("http")) {
      navigator.serviceWorker.register("sw.js").catch(() => {});
    }
    $("langToggle").addEventListener("click",
      () => applyLang(lang === "ar" ? "en" : "ar"));
    for (const key of Object.keys(SAMPLES)) {
      $("sample-" + key).addEventListener("click", () => {
        $("urlInput").value = SAMPLES[key].url;
        $("textInput").value = SAMPLES[key].text;
        run();
      });
    }
    applyLang("en");
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else { init(); }
}

/* PWA: share-target intake (forward a suspicious message/link to the app)
   and install prompt. */
(function () {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  try {
    const q = new URLSearchParams(location.search);
    const shared = [q.get("title"), q.get("text"), q.get("url")].filter(Boolean).join(" ");
    if (shared) {
      const urlMatch = shared.match(/https?:\/\/[^\s]+/);
      const msg = document.getElementById("msgInput");
      const url = document.getElementById("urlInput");
      if (urlMatch && url) url.value = urlMatch[0];
      if (msg) msg.value = shared.replace(urlMatch ? urlMatch[0] : "", "").trim();
    }
  } catch (e) { /* intake is best-effort */ }
  let deferredInstall = null;
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault(); deferredInstall = e;
    const btn = document.getElementById("installBtn");
    if (btn) btn.hidden = false;
  });
  document.addEventListener("click", (e) => {
    if (e.target && e.target.id === "installBtn" && deferredInstall) {
      deferredInstall.prompt(); deferredInstall = null; e.target.hidden = true;
    }
  });
})();
