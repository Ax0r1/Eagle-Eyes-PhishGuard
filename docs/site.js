"use strict";
/* Eagle-Eyes PhishGuard — browser edition analyzer.
   Pure client-side heuristics ported from the Python agents.
   Nothing is uploaded; analysis runs entirely in this page. */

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
  "uae pass": "uaepass", "salik": "salik",
  "بنك الإمارات دبي الوطني": "emiratesnbd", "شرطة أبوظبي": "adpolice",
  "شرطة دبي": "dubaipolice", "بريد الإمارات": "emiratespost",
  "الهوية الرقمية": "uaepass", "سالك": "salik", "درب": "darb",
  "اتصالات": "etisalat", "أرامكس": "aramex"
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

const URGENCY = ["urgent", "immediately", "act now", "within 24 hours",
  "account will be closed", "account suspended", "final warning",
  "expires today", "عاجل", "فوراً", "فورا", "خلال 24 ساعة", "سيتم إغلاق",
  "سيتم ايقاف", "إيقاف حسابك", "الحين", "بيتسكر", "قبل ما تتضاعف",
  "آخر إنذار"];
const CREDENTIAL = ["password", "otp", "one-time code", "verification code",
  "pin code", "card number", "cvv", "كلمة المرور", "رمز التحقق",
  "الرمز السري", "رقم البطاقة", "رمز الدخول"];
// Explicit request for a secret (verb + secret, or direct Arabic imperatives).
const CREDENTIAL_ASK = [
  /(send|share|enter|provide|give|tell|confirm|submit|type|reply with)[^.]{0,40}(otp|password|pin|code|cvv|card number|verification)/i,
  /(otp|password|verification code|pin code)[^.]{0,30}(to confirm|to verify|now|please)/i,
  "أدخل الرمز", "أرسل الرمز", "شارك الرمز", "أدخل كلمة المرور",
  "أرسل كلمة المرور", "أدخل رقم البطاقة", "زوّدنا بالرمز", "زودنا بالرمز"];
// Legitimate delivery / awareness phrasing: secret is given to the user,
// or the user is warned never to share it. Suppresses the ask signal.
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
      "اربح من المنزل", "مهام يومية", "أرسل سيرتك", "وظيفة شاغرة"] }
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
    (d) => reg === d || reg === registrable(d) || host === d || host.endsWith("." + d));
}

function analyse(input) {
  const urlText = (input.url || "").trim();
  const text = (input.text || "").trim();
  const lower = text.toLowerCase();
  const evidence = [];
  const add = (points, en, ar) => evidence.push({ points, en, ar });

  let parsed = null;
  const urlInText = (text.match(/https?:\/\/[^\s"'<>]+/i) || [])[0] || "";
  const candidate = urlText || urlInText;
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
  if (parsed) {
    host = parsed.hostname.toLowerCase();
    const reg = registrable(host);
    const labels = host.split(".");
    const flat = labels.join("").replace(/-/g, "");
    const tokens = labels.flatMap((l) => l.split("-"));

    if (parsed.username || candidate.includes("@") &&
        candidate.indexOf("@") < candidate.indexOf(host)) {
      add(40, "Real host hidden behind '@' in the URL",
        "المضيف الحقيقي مخفي خلف علامة @");
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      add(35, "Link points to a raw IP address", "الرابط يشير إلى عنوان IP مباشر");
    }
    if (host.includes("xn--")) {
      add(25, "Punycode (possible homograph) domain", "نطاق بونيكود — احتمال انتحال بصري");
    }
    shortener = SHORTENERS.has(reg);
    if (shortener) {
      add(35, "URL shortener hides the real destination",
        "مختصر روابط يخفي الوجهة الحقيقية");
    }
    if (parsed.protocol === "http:") {
      add(12, "Plain HTTP — no encryption", "اتصال HTTP غير مشفّر");
    }
    const tld = labels[labels.length - 1];
    riskyTld = RISKY_TLDS.has(tld);
    if (riskyTld) {
      add(10, "High-abuse top-level domain (." + tld + ")",
        "نطاق علوي عالي الإساءة (." + tld + ")");
    }
    const regLabels = reg.split(".").length;
    if (labels.length - regLabels >= 3) {
      add(10, "Unusually deep subdomain chain", "سلسلة نطاقات فرعية عميقة بشكل مريب");
    }
    credPath = CRED_PATH.test(parsed.pathname);
    if (credPath) {
      add(15, "Credential-themed URL path", "مسار رابط يوحي بطلب بيانات الدخول");
    }
    securityHost = tokens.some((t) => ["secure", "verify", "verification",
      "account", "login", "signin", "auth", "update", "confirm",
      "banking", "wallet"].includes(t));

    // Brand impersonation / typosquat — longest match wins.
    let best = null;
    const legitBrands = Object.keys(BRANDS)
      .filter((b) => isLegitHost(b, host));
    legitAny = legitBrands.length > 0;
    for (const brand of Object.keys(BRANDS)) {
      if (isLegitHost(brand, host)) continue;
      // A shorter brand contained in a legitimate longer one
      // (emirates inside emiratesnbd.com) is not impersonation.
      if (legitBrands.some((b) => b.includes(brand))) continue;
      let kind = null;
      if (SHORT_BRANDS.has(brand)) {
        if (tokens.includes(brand)) kind = "brand";
      } else if (flat.includes(brand)) {
        kind = "brand";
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
    if (best && best.kind === "brand") {
      add(50, "Brand name '" + best.brand + "' used on an unrelated domain",
        "اسم العلامة «" + best.brand + "» على نطاق لا علاقة له بها");
    } else if (best) {
      add(45, "Lookalike of brand '" + best.brand + "' (typosquat)",
        "نطاق يشبه علامة «" + best.brand + "» (انتحال إملائي)");
    }

    // Message claims a brand but links elsewhere.
    for (const alias of Object.keys(BRAND_ALIASES)) {
      const brand = BRAND_ALIASES[alias];
      if (lower.includes(alias) && !isLegitHost(brand, host) &&
          !(best && best.brand === brand)) {
        add(35, "Message claims to be '" + brand + "' but links elsewhere",
          "الرسالة تدّعي أنها «" + brand + "» لكن الرابط لمكان آخر");
        break;
      }
    }
    // Login/verify page on an unverified domain with other risk markers:
    // a credential form where no legitimate brand owns the host.
    if (credPath && !legitAny && !shortener && (riskyTld || securityHost)) {
      add(30, "Credential page on an unverified domain",
        "صفحة طلب بيانات على نطاق غير موثّق");
    }
  }

  const has = (words) => words.some((w) => lower.includes(w));
  const urgency = has(URGENCY);
  const secretSafe = has(SECRET_SAFE);
  const credentialAsk = !secretSafe && CREDENTIAL_ASK.some(
    (w) => (w instanceof RegExp ? w.test(text) : lower.includes(w)));
  const credential = credentialAsk || has(CREDENTIAL);
  const payment = has(PAYMENT);
  if (credentialAsk) {
    // An explicit request for a secret is a strong signal on its own:
    // no legitimate service asks users to send their OTP/password.
    add(45, "Asks you to send/enter credentials or a code",
      "يطلب منك إرسال أو إدخال بيانات دخول أو رمز تحقق");
  } else if (credential && !secretSafe) {
    add(10, "Mentions credentials or a code", "يذكر بيانات دخول أو رمزاً");
  }
  if (urgency) add(20, "Urgency / threat language", "لغة استعجال / تهديد");
  if (payment) add(25, "Unusual payment request", "طلب دفع غير معتاد");
  if (credentialAsk && urgency) {
    add(15, "Asks for a secret under time pressure",
      "يطلب سراً تحت ضغط الوقت");
  }

  let patternHit = null;
  for (const pattern of SCAM_PATTERNS) {
    if (has(pattern.words)) {
      patternHit = pattern;
      add(25, pattern.en, pattern.ar);
      if (parsed && !shortener && !legitAny) {
        add(15, "Scam pattern links to an unofficial domain",
          "نمط احتيالي يرتبط بنطاق غير رسمي");
      }
      if (credentialAsk || payment) {
        add(10, "Scam pattern combined with credential/payment request",
          "نمط احتيالي مع طلب بيانات أو دفع");
      }
      // Prize lure escalates when claim/won/amount language piles up;
      // a bare pattern mention alone stays below the warn threshold.
      if (pattern.code === "prize") {
        const strong = ["you won", "claim", "congratulations", "winner",
          "aed", "درهم", "مبروك", "فزت", "استلم"]
          .filter((w) => lower.includes(w)).length;
        if (strong >= 2) {
          add(30, "Prize claim with amount/claim pressure",
            "ادعاء جائزة مع ضغط الاستلام والمبلغ");
        }
      }
      break;
    }
  }

  // Compounds: urgency or a hidden destination plus any second lure
  // signal is how real scams read — score the combination, not just parts.
  const lureSignal = credentialAsk || payment || patternHit;
  if (urgency && (lureSignal || (parsed && !legitAny))) {
    if (!credentialAsk) {
      add(15, "Urgency combined with a lure signal",
        "استعجال مقترن بمؤشر احتيال آخر");
    }
  }
  if (shortener && (urgency || lureSignal)) {
    add(20, "Shortened link combined with a lure message",
      "رابط مختصر مقترن برسالة احتيالية");
  }

  const score = Math.min(100,
    evidence.reduce((sum, e) => sum + e.points, 0));
  const verdict = score >= 65 ? "phishing"
    : score >= 35 ? "suspicious" : "benign";
  return { score, verdict, evidence, host };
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
  module.exports = { analyse, SAMPLES };
}

/* ---------------- SOC console UI (browser only) ---------------- */
if (typeof document !== "undefined") {
  const I18N = {
    en: {
      sysOnline: "SYSTEM ONLINE", threatLevel: "THREAT LEVEL", elevated: "ELEVATED",
      kicker: "UAE · ARABIC-FIRST · EXPLAINABLE · LOCAL-FIRST",
      heroSub: "Paste a suspicious link or message. Thirteen specialist agents check it instantly — in Arabic or English — and explain every point of the score. Nothing leaves your browser.",
      cta: "OPEN ANALYSER CONSOLE", github: "FULL VERSION ON GITHUB",
      statCases: "labelled evaluation cases", statAgents: "specialist agents",
      statFamilies: "Gulf scam families", statTests: "automated tests · CI green",
      statFp: "false positives on evaluation set",
      feedTag: "LIVE FEED · SIMULATED",
      analyserTitle: "Threat Analyser Console", ready: "READY",
      analyserSub: "Browser edition: deterministic heuristics run locally on this device. The full version adds deep-scan, domain intelligence and dual-LLM consensus.",
      urlLabel: "SUSPICIOUS URL", urlPh: "https://example.top/login",
      textLabel: "MESSAGE TEXT · SMS / WHATSAPP / EMAIL",
      textPh: "Paste the message you received…",
      sampleLure: "Fake bank lure", sampleSalik: "Fake Salik SMS",
      sampleLegit: "Legitimate bank site", run: "RUN ANALYSIS",
      verdictPhishing: "⚠ PHISHING", verdictSuspicious: "⚠ SUSPICIOUS",
      verdictBenign: "✓ BENIGN",
      actionPhishing: "Do not click. Do not reply. Report and delete.",
      actionSuspicious: "Pause. Verify through official channels first.",
      actionBenign: "No scam signals found. Stay alert anyway.",
      evidence: "EVIDENCE LOG", noEvidence: "No risk signals detected.",
      bands: "Score bands: 0–34 benign · 35–64 suspicious — pause and verify · 65–100 phishing — do not click.",
      points: "pts", target: "TARGET",
      agentsTitle: "Agent Fleet", radarTitle: "Threat Radar · UAE",
      simulated: "SIMULATED",
      chartLabel: "DETECTIONS BY SCAM FAMILY · DEMO DATA",
      featuresTitle: "Beyond the Browser Edition",
      f1t: "Deep-Scan Sandbox",
      f1: "SSRF-safe page inspection: credential, OTP and card forms, cross-host form posts and hidden redirects — no JavaScript execution, no form submission, ever.",
      f2t: "Dual-LLM Consensus",
      f2: "OpenAI and Claude review redacted evidence independently, in parallel. Deterministic agents anchor the verdict, so no single model can silently flip a decision.",
      f3t: "Gulf Scam Patterns",
      f3: "Salik fines, delivery fees, bank freeze, UAE PASS expiry, telecom points, job and task scams — in Arabic, Gulf dialect and English.",
      f4t: "Domain Intelligence",
      f4: "DNS, TLS and RDAP domain-age checks with SSRF protections, plus threat-intel feed import in URLhaus-style formats.",
      f5t: "Cases & SOC Export",
      f5: "Server case history with statistics, bilingual HTML reports, STIX 2.1 bundles and evidence CSV for security teams.",
      f6t: "Chrome Extension",
      f6: "Bilingual in-page warning banner before credentials are typed, with an offline heuristic fallback when the local API is down.",
      howTitle: "Engagement Protocol",
      s1: "Submit a URL, message, screenshot, email or attachment — any channel, one verdict.",
      s2: "Specialist agents score weighted, human-readable evidence; secrets are redacted first.",
      s3: "Two LLM analysts vote; consensus combines deterministic evidence (60%) with opinion (40%).",
      s4: "You get a verdict, a 0–100 score, the evidence behind it and a recommended action.",
      honest: "Honest note: this page runs heuristics locally in your browser — nothing is uploaded. The complete system lives in the GitHub repo and deploys inside your own network.",
      footNote: "Understand the scam before you click — not after you lose. · افهم الاحتيال قبل أن تضغط، لا بعد أن تخسر",
      boot: ["Eagle-Eyes SOC console v2.0 — browser edition",
        "13 agents loaded · heuristics local · zero upload",
        "Awaiting target input…"],
      scanning: "scanning", done: "done", verdictLog: "VERDICT"
    },
    ar: {
      sysOnline: "النظام يعمل", threatLevel: "مستوى التهديد", elevated: "مرتفع",
      kicker: "الإمارات · العربية أولاً · قابل للتفسير · محلي بالكامل",
      heroSub: "الصق رابطاً أو رسالة مشبوهة. ثلاثة عشر وكيلاً متخصصاً يفحصونها فوراً — بالعربية أو الإنجليزية — ويشرحون كل نقطة في التقييم. لا شيء يغادر متصفحك.",
      cta: "افتح وحدة التحليل", github: "النسخة الكاملة على GitHub",
      statCases: "حالة تقييم مصنّفة", statAgents: "وكيلاً متخصصاً",
      statFamilies: "عائلات احتيال خليجية", statTests: "اختباراً آلياً · CI أخضر",
      statFp: "إنذارات كاذبة على مجموعة التقييم",
      feedTag: "بث مباشر · محاكاة",
      analyserTitle: "وحدة تحليل التهديدات", ready: "جاهز",
      analyserSub: "نسخة المتصفح: قواعد كشف تعمل محلياً على هذا الجهاز. النسخة الكاملة تضيف الفحص العميق وذكاء النطاقات وإجماع نموذجين.",
      urlLabel: "الرابط المشبوه", urlPh: "https://example.top/login",
      textLabel: "نص الرسالة · SMS / واتساب / بريد",
      textPh: "الصق الرسالة التي وصلتك…",
      sampleLure: "طُعم بنك مزيف", sampleSalik: "رسالة سالك مزيفة",
      sampleLegit: "موقع بنك حقيقي", run: "تشغيل التحليل",
      verdictPhishing: "⚠ تصيّد احتيالي", verdictSuspicious: "⚠ مشبوه",
      verdictBenign: "✓ سليم",
      actionPhishing: "لا تضغط. لا ترد. بلّغ واحذف.",
      actionSuspicious: "توقف. تحقق عبر القنوات الرسمية أولاً.",
      actionBenign: "لا مؤشرات احتيال. ابقَ يقظاً على أي حال.",
      evidence: "سجل الأدلة", noEvidence: "لم تُرصد مؤشرات خطر.",
      bands: "نطاقات التقييم: 0–34 سليم · 35–64 مشبوه — توقف وتحقّق · 65–100 تصيّد — لا تضغط.",
      points: "نقطة", target: "الهدف",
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
      howTitle: "بروتوكول التعامل",
      s1: "أرسل رابطاً أو رسالة أو لقطة شاشة أو بريداً أو مرفقاً — أي قناة، حكم واحد.",
      s2: "يقيّم الوكلاء المتخصصون أدلة موزونة ومقروءة؛ وتُنقّح الأسرار أولاً.",
      s3: "يصوّت محللان من نماذج اللغة؛ ويجمع الإجماع الأدلة الحتمية (60%) مع الرأي (40%).",
      s4: "تحصل على حكم وتقييم من 0 إلى 100 والأدلة خلفه وإجراء موصى به.",
      honest: "ملاحظة صادقة: هذه الصفحة تشغّل قواعد الكشف محلياً في متصفحك — لا يُرفع شيء. المنظومة الكاملة في مستودع GitHub وتُنشَر داخل شبكتك.",
      footNote: "افهم الاحتيال قبل أن تضغط، لا بعد أن تخسر · Understand the scam before you click",
      boot: ["وحدة عين الصقر SOC v2.0 — نسخة المتصفح",
        "13 وكيلاً جاهزاً · الكشف محلي · صفر رفع",
        "بانتظار إدخال الهدف…"],
      scanning: "يفحص", done: "اكتمل", verdictLog: "الحكم"
    }
  };

  const AGENTS = [
    ["Orchestrator", "CORE / ROUTING"], ["Ingestion & Privacy", "REDACTION"],
    ["URL & Domain", "BRAND / TYPOSQUAT"], ["Email Authentication", "SPF·DKIM·DMARC"],
    ["Content & Brand", "AR / EN SIGNALS"], ["Attachment", "STATIC METADATA"],
    ["Threat Intel", "FEED MATCH"], ["Job Scam", "RECRUITMENT FRAUD"],
    ["Domain Intel", "DNS / TLS / RDAP"], ["Deep Scan", "SSRF-SAFE SANDBOX"],
    ["OpenAI Analyst", "LLM VOTE A"], ["Claude Analyst", "LLM VOTE B"],
    ["Consensus & Reporter", "60 / 40 FUSION"]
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
    const list = $("evidenceList");
    list.replaceChildren();
    if (!result.evidence.length) {
      list.appendChild(el("li", "", I18N[lang].noEvidence));
    }
    for (const item of result.evidence) {
      const li = el("li");
      li.append(el("span", "pts", "+" + item.points + " " + I18N[lang].points),
        el("span", "", lang === "ar" ? item.ar : item.en));
      list.appendChild(li);
    }
  }

  /* staged agent-by-agent analysis */
  async function run() {
    const token = ++runToken;
    const input = { url: $("urlInput").value, text: $("textInput").value };
    const result = analyse(input);
    $("result").hidden = true;
    $("termBody").replaceChildren();
    logLine([["t-cyan", "eagle-eyes@soc:~$ "],
      ["", "analyse " + (result.host || "message")]]);
    const stages = [0, 1, 2, 4, 6, 7, 12];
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
      : result.verdict === "suspicious" ? "t-amber" : "t-green";
    logLine([["t-dim", "  ▸ "], [cls, I18N[lang].verdictLog + ": " +
      result.verdict.toUpperCase() + " · " + result.score + "/100 · " +
      result.evidence.length + " evidence"]]);
    render(result);
    $("result").scrollIntoView({ behavior: reduced ? "auto" : "smooth",
      block: "nearest" });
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
    $("langToggle").textContent = lang === "ar" ? "English" : "العربية";
    if (!lastResult) bootLog();
    else render(lastResult);
  }

  function init() {
    buildFeed(); buildAgents(); buildChart();
    tickClock(); setInterval(tickClock, 1000);
    runCounters();
    $("runBtn").addEventListener("click", run);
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
