"use strict";
/*
 * Popup: analyse the current tab URL.
 * 1) Try the local Eagle-Eyes-PhishGuard API (configurable base URL,
 *    stored in chrome.storage) at POST /v1/analyse.
 * 2) If it is unreachable, fall back to the offline heuristic engine in
 *    background.js and label the result clearly as offline mode.
 */

const DEFAULT_API_BASE = "http://127.0.0.1:8000";

const STRINGS = {
  en: {
    title: "Eagle-Eyes PhishGuard",
    checking: "Checking this tab…",
    recheck: "Check again",
    settings: "Settings",
    apiBase: "Local API base URL",
    save: "Save",
    saved: "Saved",
    apiHint: "Run the Eagle-Eyes-PhishGuard API locally for full "
      + "multi-agent analysis. Without it, the extension falls back "
      + "to offline checks.",
    onlineMode: "Full analysis via local API",
    offlineMode: "Offline mode — local API unreachable, heuristic check only",
    noUrl: "This tab has no web URL to check.",
    verdicts: {
      phishing: "Phishing", suspicious: "Suspicious",
      benign: "Looks safe", unknown: "Unknown",
    },
    actions: {
      allow: "Recommended action: allow",
      warn: "Recommended action: warn — verify before entering anything",
      quarantine: "Recommended action: quarantine — do not enter credentials",
      report: "Recommended action: report this site",
    },
    risk: (score) => `Risk ${score}/100`,
    noEvidence: "No suspicious signals found.",
  },
  ar: {
    title: "عين الصقر — حارس التصيّد",
    checking: "جارٍ فحص هذا التبويب…",
    recheck: "فحص مرة أخرى",
    settings: "الإعدادات",
    apiBase: "عنوان واجهة التحليل المحلية",
    save: "حفظ",
    saved: "تم الحفظ",
    apiHint: "شغّل واجهة Eagle-Eyes-PhishGuard محلياً للتحليل الكامل "
      + "متعدد الوكلاء. بدونها يعمل الامتداد بوضع الفحص دون اتصال.",
    onlineMode: "تحليل كامل عبر الواجهة المحلية",
    offlineMode: "وضع دون اتصال — الواجهة المحلية غير متاحة، فحص إرشادي فقط",
    noUrl: "لا يوجد رابط ويب لفحصه في هذا التبويب.",
    verdicts: {
      phishing: "تصيّد احتيالي", suspicious: "مشبوه",
      benign: "يبدو آمناً", unknown: "غير معروف",
    },
    actions: {
      allow: "الإجراء الموصى به: السماح",
      warn: "الإجراء الموصى به: التحذير — تحقق قبل إدخال أي بيانات",
      quarantine: "الإجراء الموصى به: العزل — لا تُدخل بيانات الدخول",
      report: "الإجراء الموصى به: الإبلاغ عن هذا الموقع",
    },
    risk: (score) => `درجة الخطر ${score}/100`,
    noEvidence: "لم يتم العثور على مؤشرات مشبوهة.",
  },
};

let lang = "en";
let currentUrl = "";

const $ = (id) => document.getElementById(id);

function applyLanguage() {
  const t = STRINGS[lang];
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (t[key]) el.textContent = t[key];
  });
  $("lang-toggle").textContent = lang === "ar" ? "English" : "عربي";
}

function render(result, mode) {
  const t = STRINGS[lang];
  const verdict = result.verdict || "unknown";
  const score = Number(result.score) || 0;

  $("status").hidden = true;
  $("verdict-row").hidden = false;
  $("score-bar").hidden = false;

  const verdictEl = $("verdict");
  verdictEl.textContent = t.verdicts[verdict] || verdict;
  verdictEl.className = verdict;
  $("score").textContent = t.risk(score);

  const fill = $("score-fill");
  fill.style.width = `${Math.max(0, Math.min(100, score))}%`;
  fill.className = verdict;

  const modeEl = $("mode");
  modeEl.textContent = mode === "offline" ? t.offlineMode : t.onlineMode;
  modeEl.className = mode === "offline" ? "mode offline" : "mode";

  $("summary").textContent = result.summary || "";

  const list = $("evidence");
  list.replaceChildren();
  const evidence = Array.isArray(result.evidence) ? result.evidence : [];
  if (!evidence.length) {
    const li = document.createElement("li");
    li.textContent = t.noEvidence;
    list.append(li);
  }
  for (const item of evidence) {
    const li = document.createElement("li");
    const title = (lang === "ar" && item.title_ar) || item.title_en
      || item.title || item.code || "";
    li.append(document.createTextNode(title));
    if (item.points) {
      const points = document.createElement("span");
      points.className = "points";
      points.textContent = ` (+${item.points})`;
      li.append(points);
    }
    if (item.detail) {
      const detail = document.createElement("span");
      detail.className = "detail";
      detail.dir = "auto";
      detail.textContent = item.detail;
      li.append(detail);
    }
    list.append(li);
  }

  $("action").textContent =
    t.actions[result.recommended_action] || "";
}

async function apiBase() {
  const stored = await chrome.storage.local.get("apiBase");
  return (stored.apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
}

async function analyseViaApi(url) {
  const base = await apiBase();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(`${base}/v1/analyse`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, network_checks: true, language: lang }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

function analyseOffline(url) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: "offline-check", url }, (result) => {
      if (chrome.runtime.lastError || !result) {
        resolve({ verdict: "unknown", score: 0, evidence: [],
          recommended_action: "warn" });
      } else {
        resolve(result);
      }
    });
  });
}

async function check() {
  const t = STRINGS[lang];
  $("status").hidden = false;
  $("status").textContent = t.checking;
  $("verdict-row").hidden = true;
  $("score-bar").hidden = true;
  $("evidence").replaceChildren();
  $("summary").textContent = "";
  $("mode").textContent = "";
  $("action").textContent = "";

  if (!currentUrl || !/^https?:/i.test(currentUrl)) {
    $("status").textContent = t.noUrl;
    return;
  }
  try {
    render(await analyseViaApi(currentUrl), "online");
  } catch (_err) {
    render(await analyseOffline(currentUrl), "offline");
  }
}

async function init() {
  const stored = await chrome.storage.local.get(["apiBase", "lang"]);
  lang = stored.lang === "ar" || stored.lang === "en"
    ? stored.lang
    : ((navigator.language || "").toLowerCase().startsWith("ar") ? "ar" : "en");
  $("api-base").value = stored.apiBase || DEFAULT_API_BASE;
  applyLanguage();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentUrl = (tab && tab.url) || "";
  $("tab-url").textContent = currentUrl;
  await check();
}

$("recheck").addEventListener("click", check);

$("lang-toggle").addEventListener("click", async () => {
  lang = lang === "ar" ? "en" : "ar";
  await chrome.storage.local.set({ lang });
  applyLanguage();
  await check();
});

$("save-api").addEventListener("click", async () => {
  const value = $("api-base").value.trim().replace(/\/+$/, "")
    || DEFAULT_API_BASE;
  // Ask for host access only for the exact origin the user configured.
  try {
    const origin = `${new URL(value).origin}/*`;
    await chrome.permissions.request({ origins: [origin] });
  } catch (_err) { /* invalid URL or permission declined; save anyway */ }
  await chrome.storage.local.set({ apiBase: value });
  $("save-api").textContent = STRINGS[lang].saved;
  setTimeout(() => { $("save-api").textContent = STRINGS[lang].save; }, 1500);
  await check();
});

init();
