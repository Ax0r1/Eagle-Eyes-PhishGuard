"use strict";
/*
 * Eagle-Eyes PhishGuard — offline heuristic engine (service worker).
 *
 * This mirrors the deterministic URL agent in app/agents.py so the
 * extension still protects the user when the local API is not running.
 * It never fetches the suspicious URL; it only inspects its structure.
 */

// Brand token -> legitimate registrable domain. UAE brands first: bank,
// delivery, telecom and government impersonation is the dominant local lure.
const BRANDS = {
  emiratesnbd: "emiratesnbd.com",
  adcb: "adcb.com",
  bankfab: "bankfab.com",
  mashreq: "mashreq.com",
  dubaiislamicbank: "dib.ae",
  emiratespost: "emiratespost.gov.ae",
  aramex: "aramex.com",
  etisalat: "etisalat.ae",
  uaepass: "uaepass.ae",
  mohre: "mohre.gov.ae",
  adnoc: "adnoc.ae",
  etihad: "etihad.com",
  flydubai: "flydubai.com",
  emirates: "emirates.com",
  noon: "noon.com",
  talabat: "talabat.com",
  careem: "careem.com",
  tabby: "tabby.ai",
  tamara: "tamara.co",
  paypal: "paypal.com",
  microsoft: "microsoft.com",
  apple: "apple.com",
  google: "google.com",
  amazon: "amazon.com",
  netflix: "netflix.com",
  instagram: "instagram.com",
  whatsapp: "whatsapp.com",
  binance: "binance.com",
  dhl: "dhl.com",
  fedex: "fedex.com",
};

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
  "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
]);

const RISKY_TLDS = new Set([
  "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml",
  "cf", "ga", "work", "support", "online", "site", "fun", "icu",
]);

// Second-level suffixes where the registrable domain has three labels.
const MULTI_SUFFIXES = new Set([
  "gov.ae", "co.ae", "ac.ae", "org.ae", "com.ae", "net.ae",
  "co.uk", "org.uk", "com.sa", "gov.sa", "com.eg", "gov.eg",
]);

function registrable(host) {
  const parts = host.toLowerCase().replace(/\.$/, "").split(".");
  if (parts.length >= 3 && MULTI_SUFFIXES.has(parts.slice(-2).join("."))) {
    return parts.slice(-3).join(".");
  }
  return parts.length >= 2 ? parts.slice(-2).join(".") : host.toLowerCase();
}

function levenshtein(a, b) {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const tmp = row[j];
      row[j] = Math.min(
        row[j] + 1,
        row[j - 1] + 1,
        prev + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      prev = tmp;
    }
  }
  return row[b.length];
}

function similarity(a, b) {
  if (!a || !b) return 0;
  return 1 - levenshtein(a, b) / Math.max(a.length, b.length);
}

function ev(code, titleEn, titleAr, detail, points) {
  return { code, title_en: titleEn, title_ar: titleAr, detail, points };
}

function offlineCheck(rawUrl) {
  const evidence = [];
  let parsed;
  try {
    parsed = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`);
  } catch (_err) {
    return {
      verdict: "unknown", score: 0, recommended_action: "warn",
      evidence: [ev("url_unparseable", "Unparseable URL",
        "رابط غير قابل للتحليل", String(rawUrl).slice(0, 120), 10)],
      mode: "offline",
    };
  }

  const host = (parsed.hostname || "").toLowerCase();
  const reg = registrable(host);
  const labels = host.split(".");

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    evidence.push(ev("ip_host", "URL uses a raw IP address",
      "الرابط يستخدم عنوان IP مباشراً",
      `${host} instead of a domain name`, 25));
  }
  if (parsed.username || parsed.password) {
    evidence.push(ev("url_userinfo", "URL hides its real host behind '@'",
      "الرابط يخفي وجهته الحقيقية خلف '@'",
      "Text before '@' is not the destination", 30));
  }
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    evidence.push(ev("punycode", "Punycode / possible homograph domain",
      "نطاق بونيكود / احتمال انتحال بصري", host, 20));
  }
  if (SHORTENERS.has(host)) {
    evidence.push(ev("shortener", "URL shortener hides the destination",
      "رابط مختصر يخفي الوجهة", host, 15));
  }
  const tld = labels[labels.length - 1] || "";
  if (RISKY_TLDS.has(tld)) {
    evidence.push(ev("risky_tld", "High-abuse top-level domain",
      "نطاق علوي كثير الاستخدام في الاحتيال", `.${tld}`, 8));
  }
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
  if (!isIp && labels.length >= 4) {
    evidence.push(ev("deep_subdomain", "Unusually deep subdomain chain",
      "سلسلة نطاقات فرعية طويلة بشكل غير معتاد", host, 10));
  }
  if ((host.match(/-/g) || []).length >= 3) {
    evidence.push(ev("many_hyphens", "Domain contains many hyphens",
      "النطاق يحتوي على شرطات كثيرة", host, 8));
  }
  if (parsed.protocol === "http:") {
    evidence.push(ev("plain_http", "Plain HTTP, no TLS",
      "اتصال HTTP غير مشفر", rawUrl.slice(0, 120), 8));
  }
  const path = `${parsed.pathname}?${parsed.search}`.toLowerCase();
  if (/(login|signin|verify|secure|account|update|confirm|wallet|otp)/.test(path)) {
    evidence.push(ev("credential_path", "Credential-themed URL path",
      "مسار رابط يوحي بطلب بيانات الدخول", parsed.pathname.slice(0, 120), 8));
  }

  // Brand impersonation / typosquat — count at most one brand signal.
  const squashed = host.replace(/[^a-z0-9]/g, "");
  const sld = labels.length >= 2 ? labels[labels.length - 2] : host;
  // Brands whose real domain this is (e.g. "emiratesnbd" on
  // emiratesnbd.com): a shorter brand contained in that name
  // ("emirates") must not flag the legitimate site.
  const legitBrands = Object.entries(BRANDS)
    .filter(([, realDomain]) => reg === realDomain)
    .map(([brand]) => brand);
  let brandSignal = null;
  for (const [brand, realDomain] of Object.entries(BRANDS)) {
    if (reg === realDomain) continue;
    if (legitBrands.some((legit) => legit.includes(brand))) continue;
    if (squashed.includes(brand)) {
      brandSignal = ev("brand_in_domain",
        `Brand name '${brand}' used on an unrelated domain`,
        `اسم العلامة '${brand}' مستخدم على نطاق غير رسمي`,
        `${host} is not ${realDomain}`, 35);
      break;
    }
    if (!brandSignal && similarity(sld, brand) >= 0.82) {
      brandSignal = ev("typosquat",
        `Domain resembles '${brand}' (possible typosquat)`,
        `النطاق يشبه '${brand}' (انتحال محتمل)`,
        `${host} vs ${realDomain}`, 30);
    }
  }
  if (brandSignal) evidence.push(brandSignal);

  const score = Math.min(100, evidence.reduce((sum, e) => sum + e.points, 0));
  const verdict = score >= 65 ? "phishing" : score >= 35 ? "suspicious" : "benign";
  const action = verdict === "phishing" ? "quarantine"
    : verdict === "suspicious" ? "warn" : "allow";
  return { verdict, score, recommended_action: action, evidence, mode: "offline" };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.type === "offline-check" && typeof message.url === "string") {
    sendResponse(offlineCheck(message.url));
    return false;
  }
  return false;
});

// Best-effort badge: shows the offline score when the tab URL is visible
// to the extension. Failure is silent — the popup check is authoritative.
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (tab && tab.url);
  if (!url || !/^https?:/i.test(url)) return;
  const result = offlineCheck(url);
  const text = result.score >= 35 ? String(result.score) : "";
  const color = result.verdict === "phishing" ? "#b3261e" : "#b26a00";
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  if (text) chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
});
