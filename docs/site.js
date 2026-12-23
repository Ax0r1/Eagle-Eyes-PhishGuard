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
  "آخر إنذار", "فوری", "همین حالا", "مسدود می‌شود"];
const CREDENTIAL = ["password", "otp", "one-time code", "verification code",
  "pin code", "card number", "cvv", "كلمة المرور", "رمز التحقق",
  "الرمز السري", "رقم البطاقة", "أدخل الرمز", "رمز الدخول",
  "رمز عبور", "کد تأیید", "شماره کارت"];
const PAYMENT = ["pay now", "pay the fee", "payment required", "transfer",
  "gift card", "processing fee", "ادفع", "دفع الرسوم", "رسوم", "حوّل",
  "حوالة", "بطاقة هدايا", "پرداخت کنید", "واریز"];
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
    if (RISKY_TLDS.has(tld)) {
      add(10, "High-abuse top-level domain (." + tld + ")",
        "نطاق علوي عالي الإساءة (." + tld + ")");
    }
    const regLabels = reg.split(".").length;
    if (labels.length - regLabels >= 3) {
      add(10, "Unusually deep subdomain chain", "سلسلة نطاقات فرعية عميقة بشكل مريب");
    }
    if (CRED_PATH.test(parsed.pathname)) {
      add(15, "Credential-themed URL path", "مسار رابط يوحي بطلب بيانات الدخول");
    }

    // Brand impersonation / typosquat — longest match wins.
    let best = null;
    const legitBrands = Object.keys(BRANDS)
      .filter((b) => isLegitHost(b, host));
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
  }

  const has = (words) => words.some((w) => lower.includes(w));
  const urgency = has(URGENCY);
  const credential = has(CREDENTIAL);
  const payment = has(PAYMENT);
  if (credential) add(30, "Asks for credentials or a code",
    "يطلب بيانات دخول أو رمز تحقق");
  if (urgency) add(20, "Urgency / threat language", "لغة استعجال / تهديد");
  if (payment) add(25, "Unusual payment request", "طلب دفع غير معتاد");
  if (credential && urgency) {
    add(15, "Asks for a secret under time pressure",
      "يطلب سراً تحت ضغط الوقت");
  }

  for (const pattern of SCAM_PATTERNS) {
    if (has(pattern.words)) {
      add(25, pattern.en, pattern.ar);
      if (parsed && !shortener) {
        add(15, "Scam pattern links to an unofficial domain",
          "نمط احتيالي يرتبط بنطاق غير رسمي");
      }
      if (credential || payment) {
        add(10, "Scam pattern combined with credential/payment request",
          "نمط احتيالي مع طلب بيانات أو دفع");
      }
      break;
    }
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

/* ---------------- UI (browser only) ---------------- */
if (typeof document !== "undefined") {
  const I18N = {
    en: {
      tagline: "Multi-agent anti-phishing, built for the UAE",
      heroSub: "Paste a suspicious link or message. Eagle-Eyes checks it " +
        "instantly — in Arabic or English — and explains every point of " +
        "the score. Nothing leaves your browser.",
      cta: "Analyse now", github: "Full version on GitHub",
      analyserTitle: "Live analyser",
      analyserSub: "Browser edition: deterministic heuristics run locally. " +
        "The full version adds deep-scan, domain intel and dual-LLM consensus.",
      urlLabel: "Suspicious URL", urlPh: "https://example.top/login",
      textLabel: "Message text (SMS / WhatsApp / email)",
      textPh: "Paste the message you received…",
      sampleLure: "Fake bank lure", sampleSalik: "Fake Salik SMS",
      sampleLegit: "Legitimate bank site", run: "Analyse",
      verdictPhishing: "PHISHING", verdictSuspicious: "SUSPICIOUS",
      verdictBenign: "BENIGN",
      actionPhishing: "Do not click. Do not reply. Report and delete.",
      actionSuspicious: "Pause. Verify through official channels first.",
      actionBenign: "No scam signals found. Stay alert anyway.",
      evidence: "Evidence", noEvidence: "No risk signals detected.",
      points: "pts",
      featuresTitle: "Beyond the browser edition",
      howTitle: "How it works",
      honest: "Honest note: this page runs heuristics locally in your " +
        "browser — nothing is uploaded. The complete system (deep-scan " +
        "sandbox, domain intelligence, OpenAI + Claude consensus, case " +
        "history, STIX export, Chrome extension) lives in the GitHub repo.",
      statCases: "labelled evaluation cases",
      statAgents: "specialist agents",
      statFamilies: "Gulf scam families",
      statTests: "automated tests, CI green"
    },
    ar: {
      tagline: "مكافحة تصيّد متعددة الوكلاء، مصممة للإمارات",
      heroSub: "الصق رابطاً أو رسالة مشبوهة. عين الصقر يفحصها فوراً — " +
        "بالعربية أو الإنجليزية — ويشرح كل نقطة في التقييم. لا شيء يغادر متصفحك.",
      cta: "حلّل الآن", github: "النسخة الكاملة على GitHub",
      analyserTitle: "المحلّل المباشر",
      analyserSub: "نسخة المتصفح: قواعد كشف تعمل محلياً. النسخة الكاملة تضيف " +
        "الفحص العميق وذكاء النطاقات وإجماع نموذجين.",
      urlLabel: "الرابط المشبوه", urlPh: "https://example.top/login",
      textLabel: "نص الرسالة (SMS / واتساب / بريد)",
      textPh: "الصق الرسالة التي وصلتك…",
      sampleLure: "طُعم بنك مزيف", sampleSalik: "رسالة سالك مزيفة",
      sampleLegit: "موقع بنك حقيقي", run: "تحليل",
      verdictPhishing: "تصيّد احتيالي", verdictSuspicious: "مشبوه",
      verdictBenign: "سليم",
      actionPhishing: "لا تضغط. لا ترد. بلّغ واحذف.",
      actionSuspicious: "توقف. تحقق عبر القنوات الرسمية أولاً.",
      actionBenign: "لا مؤشرات احتيال. ابقَ يقظاً على أي حال.",
      evidence: "الأدلة", noEvidence: "لم تُرصد مؤشرات خطر.",
      points: "نقطة",
      featuresTitle: "ما وراء نسخة المتصفح",
      howTitle: "كيف يعمل",
      honest: "ملاحظة صادقة: هذه الصفحة تشغّل قواعد الكشف محلياً في متصفحك — " +
        "لا يُرفع شيء. المنظومة الكاملة (فحص عميق، ذكاء نطاقات، إجماع " +
        "OpenAI وClaude، سجل قضايا، تصدير STIX، امتداد كروم) في مستودع GitHub.",
      statCases: "حالة تقييم مصنّفة",
      statAgents: "وكيلاً متخصصاً",
      statFamilies: "عائلات احتيال خليجية",
      statTests: "اختباراً آلياً، CI أخضر"
    }
  };
  let lang = "en";

  const $ = (id) => document.getElementById(id);
  function applyLang(next) {
    lang = next;
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (I18N[lang][key]) el.textContent = I18N[lang][key];
    });
    $("urlInput").placeholder = I18N[lang].urlPh;
    $("textInput").placeholder = I18N[lang].textPh;
    $("langToggle").textContent = lang === "ar" ? "English" : "العربية";
    if (lastResult) render(lastResult);
  }

  let lastResult = null;
  function render(result) {
    lastResult = result;
    const box = $("result");
    box.hidden = false;
    box.className = "result " + result.verdict;
    const cap = result.verdict[0].toUpperCase() + result.verdict.slice(1);
    $("verdictText").textContent = I18N[lang]["verdict" + cap];
    $("actionText").textContent = I18N[lang]["action" + cap];
    $("scoreText").textContent = String(result.score);
    const gauge = $("gauge");
    gauge.style.setProperty("--score", result.score);
    gauge.setAttribute("aria-label", "Score " + result.score + " / 100");
    const list = $("evidenceList");
    list.replaceChildren();
    if (!result.evidence.length) {
      const li = document.createElement("li");
      li.textContent = I18N[lang].noEvidence;
      list.appendChild(li);
    }
    for (const item of result.evidence) {
      const li = document.createElement("li");
      const badge = document.createElement("span");
      badge.className = "pts";
      badge.textContent = "+" + item.points + " " + I18N[lang].points;
      const label = document.createElement("span");
      label.textContent = lang === "ar" ? item.ar : item.en;
      li.append(badge, label);
      list.appendChild(li);
    }
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function run() {
    render(analyse({ url: $("urlInput").value, text: $("textInput").value }));
  }
  document.addEventListener("DOMContentLoaded", () => {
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
  });
}
