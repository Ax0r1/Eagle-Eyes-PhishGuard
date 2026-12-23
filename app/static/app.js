"use strict";

/* Eagle-Eyes-PhishGuard dashboard — vanilla JS, no external assets.
   All server/user text is rendered via textContent (never innerHTML). */

const I18N = {
  en: {
    skip: "Skip to analyser",
    tagline: "Defensive multi-agent anti-phishing analysis",
    inputHeading: "Analyse suspicious content",
    inputHint: "Paste a link, message, screenshot text or email details. Nothing is fetched or executed; suspicious content is only inspected.",
    samples: "Try a sample:",
    samplePhishing: "Phishing link",
    sampleBenign: "Legitimate message",
    sampleJob: "Arabic job-scam ad",
    urlLabel: "Suspicious URL",
    textLabel: "Message text",
    imageTextLabel: "Screenshot OCR text",
    imageTextHint: "Text extracted from a screenshot (for example a social-media ad).",
    emailLegend: "Email details (optional)",
    senderLabel: "Sender (From)",
    replyToLabel: "Reply-To",
    subjectLabel: "Subject",
    useLlm: "AI analysts (OpenAI / Claude)",
    useLlmHint: "Use configured providers in parallel consensus. Only redacted evidence is sent.",
    deepScan: "Deep scan",
    deepScanHint: "Extended pattern analysis for advanced UAE lures (slower, still offline-safe).",
    downloadHtml: "Download HTML report",
    serverHistoryHeading: "Case history (server)",
    serverHistoryEmpty: "No saved cases yet.",
    refresh: "Refresh",
    statsTotal: "Total cases",
    socHeading: "SOC overview",
    integrationsHeading: "Threat-intelligence integrations",
    integrationsEmpty: "Integration status unavailable.",
    graphHeading: "Threat graph & campaigns",
    graphEmpty: "Graph data not available on this deployment.",
    feedbackHeading: "Analyst feedback evaluation",
    configured: "configured",
    unconfigured: "unconfigured",
    graphNodes: "nodes",
    graphEdges: "edges",
    labelledCases: "labelled cases",
    deleteCase: "Delete",
    htmlReport: "HTML report",
    networkChecks: "Network checks",
    networkChecksHint: "Domain age, DNS and TLS lookups for the submitted URL.",
    analyse: "Analyse",
    analysing: "Analysing…",
    clearForm: "Clear form",
    resultsHeading: "Report",
    download: "Download JSON",
    print: "Print report",
    emptyResults: "No analysis yet. Submit content or load a sample to see the verdict, evidence and per-agent breakdown here.",
    historyHeading: "History",
    clearHistory: "Clear history",
    historyHint: "Stored only in this browser (localStorage).",
    historyEmpty: "No past analyses.",
    footer: "Defensive analysis only: this tool never sends phishing, never submits credentials and never executes attachments.",
    needInput: "Enter a URL, message text, screenshot text, or email details first.",
    requestFailed: "Analysis failed",
    verdict: { benign: "Benign", suspicious: "Suspicious", phishing: "Phishing", unknown: "Unknown" },
    action: { allow: "Allow", warn: "Warn the user", quarantine: "Quarantine", report: "Report" },
    recommendedAction: "Recommended action",
    confidence: "Confidence",
    riskScore: "Risk score",
    llmMode: "LLM mode",
    evidence: "Evidence",
    noEvidence: "No risk signals were found.",
    agents: "Per-agent breakdown",
    agentScore: "score",
    opinions: "AI analyst opinions",
    noOpinions: "No AI opinions (deterministic mode or providers not configured).",
    indicators: "Indicators",
    points: "pts",
    providersOff: "AI: deterministic mode (no provider configured)",
    providersOn: "AI providers configured",
    model: "model",
    incidentsHeading: "SOC incidents",
    incidentTitle: "Incident title",
    incidentSeverity: "Severity",
    incidentAssignee: "Assignee",
    incidentDescription: "Description",
    incidentCreate: "Create incident",
    incidentsEmpty: "No incidents yet.",
    incidentStatus: "Status",
    incidentTransition: "Apply transition",
    incidentAssign: "Assign",
    incidentEscalate: "Escalate",
    incidentTimeline: "Evidence timeline",
    incidentNote: "Add evidence / note",
    incidentAddNote: "Add to timeline",
    incidentSla: "SLA due",
    incidentFailed: "Incident request failed",
  },
  ar: {
    skip: "تخطَّ إلى أداة التحليل",
    tagline: "تحليل دفاعي متعدد الوكلاء لمكافحة التصيّد",
    inputHeading: "تحليل محتوى مشبوه",
    inputHint: "الصق رابطاً أو رسالة أو نص لقطة شاشة أو تفاصيل بريد إلكتروني. لا يتم جلب أي محتوى أو تنفيذه؛ يُفحص المحتوى المشبوه فقط.",
    samples: "جرّب مثالاً:",
    samplePhishing: "رابط تصيّد",
    sampleBenign: "رسالة سليمة",
    sampleJob: "إعلان وظيفة احتيالي",
    urlLabel: "الرابط المشبوه",
    textLabel: "نص الرسالة",
    imageTextLabel: "نص لقطة الشاشة (OCR)",
    imageTextHint: "النص المستخرج من لقطة شاشة (مثل إعلان على وسائل التواصل).",
    emailLegend: "تفاصيل البريد الإلكتروني (اختياري)",
    senderLabel: "المرسِل (From)",
    replyToLabel: "الرد إلى (Reply-To)",
    subjectLabel: "الموضوع",
    useLlm: "محلّلو الذكاء الاصطناعي (OpenAI / Claude)",
    useLlmHint: "استخدام المزوّدين المُعدّين بإجماع متوازٍ. تُرسل الأدلة المنقّحة فقط.",
    deepScan: "الفحص العميق",
    deepScanHint: "تحليل موسّع للأنماط المتقدمة في عمليات الاحتيال بالإمارات (أبطأ، وآمن دون اتصال).",
    downloadHtml: "تنزيل تقرير HTML",
    serverHistoryHeading: "سجل الحالات (الخادم)",
    serverHistoryEmpty: "لا توجد حالات محفوظة بعد.",
    refresh: "تحديث",
    statsTotal: "إجمالي الحالات",
    socHeading: "نظرة عامة — مركز العمليات الأمنية",
    integrationsHeading: "تكاملات معلومات التهديدات",
    integrationsEmpty: "حالة التكاملات غير متاحة.",
    graphHeading: "رسم التهديدات والحملات",
    graphEmpty: "بيانات الرسم غير متاحة في هذا النشر.",
    feedbackHeading: "تقييم ملاحظات المحلّلين",
    configured: "مُهيّأ",
    unconfigured: "غير مُهيّأ",
    graphNodes: "عقدة",
    graphEdges: "رابط",
    labelledCases: "حالة مُصنّفة",
    deleteCase: "حذف",
    htmlReport: "تقرير HTML",
    networkChecks: "فحوص الشبكة",
    networkChecksHint: "عمر النطاق وسجلات DNS وشهادة TLS للرابط المُدخل.",
    analyse: "تحليل",
    analysing: "جارٍ التحليل…",
    clearForm: "مسح النموذج",
    resultsHeading: "التقرير",
    download: "تنزيل JSON",
    print: "طباعة التقرير",
    emptyResults: "لا يوجد تحليل بعد. أرسل محتوى أو حمّل مثالاً لعرض الحكم والأدلة وتفصيل كل وكيل هنا.",
    historyHeading: "السجل",
    clearHistory: "مسح السجل",
    historyHint: "يُحفظ في هذا المتصفح فقط (localStorage).",
    historyEmpty: "لا توجد تحليلات سابقة.",
    footer: "تحليل دفاعي فقط: هذه الأداة لا ترسل رسائل تصيّد ولا تُدخل بيانات اعتماد ولا تنفّذ المرفقات أبداً.",
    needInput: "أدخل رابطاً أو نص رسالة أو نص لقطة شاشة أو تفاصيل بريد أولاً.",
    requestFailed: "فشل التحليل",
    verdict: { benign: "سليم", suspicious: "مشبوه", phishing: "تصيّد احتيالي", unknown: "غير معروف" },
    action: { allow: "السماح", warn: "تحذير المستخدم", quarantine: "الحجر", report: "الإبلاغ" },
    recommendedAction: "الإجراء الموصى به",
    confidence: "الثقة",
    riskScore: "درجة المخاطر",
    llmMode: "وضع النماذج",
    evidence: "الأدلة",
    noEvidence: "لم يتم العثور على مؤشرات خطر.",
    agents: "تفصيل كل وكيل",
    agentScore: "الدرجة",
    opinions: "آراء محلّلي الذكاء الاصطناعي",
    noOpinions: "لا توجد آراء ذكاء اصطناعي (الوضع الحتمي أو لا يوجد مزوّد مُعدّ).",
    indicators: "المؤشرات",
    points: "نقطة",
    providersOff: "الذكاء الاصطناعي: الوضع الحتمي (لا يوجد مزوّد مُعدّ)",
    providersOn: "مزوّدو الذكاء الاصطناعي مُعدّون",
    model: "النموذج",
    incidentsHeading: "حوادث مركز العمليات الأمنية",
    incidentTitle: "عنوان الحادثة",
    incidentSeverity: "الخطورة",
    incidentAssignee: "المسؤول",
    incidentDescription: "الوصف",
    incidentCreate: "إنشاء حادثة",
    incidentsEmpty: "لا توجد حوادث بعد.",
    incidentStatus: "الحالة",
    incidentTransition: "تطبيق الانتقال",
    incidentAssign: "تعيين",
    incidentEscalate: "تصعيد",
    incidentTimeline: "الخط الزمني للأدلة",
    incidentNote: "إضافة دليل / ملاحظة",
    incidentAddNote: "إضافة إلى الخط الزمني",
    incidentSla: "موعد اتفاقية الخدمة",
    incidentFailed: "فشل طلب الحادثة",
  },
};

const SAMPLES = {
  phishing: {
    url: "https://paypal-secure-login.example.top/verify",
    text: "URGENT: your account will be closed within 24 hours. Verify your account and send the OTP now.",
    image_text: "", sender: "PayPal Support <alert@random-domain.example>",
    reply_to: "help@other.example", subject: "Account suspended — verify now",
  },
  benign: {
    url: "https://www.paypal.com/signin",
    text: "Your monthly statement is ready. You can view it any time in your account.",
    image_text: "", sender: "service@paypal.com", reply_to: "",
    subject: "Your monthly statement is ready",
  },
  jobscam: {
    url: "", text: "",
    image_text: [
      "رأس الخيمة - للمواطنات الإماراتيات",
      "وظيفة كاشير",
      "الراتب المذكور 6,000 درهم",
      "ثانوية عامة - لا تُشترط الخبرة",
      "السيرة الذاتية PDF، عنوان الإيميل: كاشير",
      "chocoalal8876@gmail.com",
    ].join("\n"),
    sender: "", reply_to: "", subject: "وظيفة كاشير - رأس الخيمة",
  },
};

const HISTORY_KEY = "phishguard-history-v1";
const LANG_KEY = "phishguard-lang";
let lang = localStorage.getItem(LANG_KEY) === "ar" ? "ar" : "en";
let currentReport = null;
let currentLabel = "";
let currentCaseId = null;
let serverCases = [];
let serverStats = null;

const $ = (id) => document.getElementById(id);
const t = (key) => (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/* ---------------- language ---------------- */
function applyLanguage(next) {
  lang = next === "ar" ? "ar" : "en";
  localStorage.setItem(LANG_KEY, lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    node.textContent = t(node.getAttribute("data-i18n"));
  });
  renderHistory();
  renderServerHistory();
  if (currentReport) renderReport(currentReport);
  loadProviderStatus();
}

/* ---------------- provider status ---------------- */
async function loadProviderStatus() {
  const pill = $("provider-status");
  try {
    const res = await fetch("/v1/providers/status");
    if (!res.ok) throw new Error(String(res.status));
    const data = await res.json();
    const parts = [];
    for (const name of ["openai", "anthropic"]) {
      const p = data[name];
      if (p && p.configured) {
        parts.push(name + (p.model ? " (" + t("model") + ": " + p.model + ")" : ""));
      }
    }
    pill.textContent = parts.length
      ? t("providersOn") + ": " + parts.join(" · ") + " — " + t("llmMode") + ": " + (data.llm_mode || "auto")
      : t("providersOff");
  } catch (_) {
    pill.textContent = "";
  }
}

/* ---------------- form ---------------- */
function readForm() {
  return {
    url: $("url").value.trim() || null,
    text: $("text").value.trim() || null,
    image_text: $("image-text").value.trim() || null,
    sender: $("sender").value.trim() || null,
    reply_to: $("reply-to").value.trim() || null,
    subject: $("subject").value.trim() || null,
    language: lang,
    use_llm: $("use-llm").checked,
    network_checks: $("network-checks").checked,
    deep_scan: $("deep-scan").checked,
  };
}

function fillForm(values) {
  $("url").value = values.url || "";
  $("text").value = values.text || "";
  $("image-text").value = values.image_text || "";
  $("sender").value = values.sender || "";
  $("reply-to").value = values.reply_to || "";
  $("subject").value = values.subject || "";
}

function showError(message) {
  const box = $("form-error");
  box.textContent = message || "";
  box.hidden = !message;
}

async function onSubmit(event) {
  event.preventDefault();
  showError("");
  const payload = readForm();
  if (!payload.url && !payload.text && !payload.image_text &&
      !payload.sender && !payload.subject) {
    showError(t("needInput"));
    return;
  }
  const btn = $("analyse-btn");
  btn.disabled = true;
  btn.textContent = "";
  btn.append(el("span", "spinner"), document.createTextNode(t("analysing")));
  try {
    const res = await fetch("/v1/analyse", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || (t("requestFailed") + " (" + res.status + ")"));
    }
    currentReport = data;
    currentCaseId = data.case_id || null;
    currentLabel = payload.url || payload.subject ||
      (payload.text || payload.image_text || "").slice(0, 80);
    renderReport(data);
    saveHistory(currentLabel, data);
    loadServerHistory();
  } catch (err) {
    showError(t("requestFailed") + ": " + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = t("analyse");
  }
}

/* ---------------- rendering ---------------- */
function verdictWord(v) { return (I18N[lang].verdict || {})[v] || v || ""; }
function actionWord(a) { return (I18N[lang].action || {})[a] || a || ""; }

function renderReport(report) {
  const root = $("results");
  root.textContent = "";
  const verdict = report.verdict || "unknown";
  const score = Math.max(0, Math.min(100, Number(report.score) || 0));

  const banner = el("div", "verdict-banner " + verdict);
  const left = el("div");
  left.append(el("div", "verdict-word", verdictWord(verdict)));
  const meta = el("div", "verdict-meta");
  meta.append(
    document.createTextNode(t("recommendedAction") + ": "),
    el("strong", null, actionWord(report.recommended_action)),
    document.createTextNode(" · " + t("confidence") + ": "),
    el("strong", null, Math.round((Number(report.confidence) || 0) * 100) + "%"),
    document.createTextNode(" · " + t("llmMode") + ": "),
    el("strong", null, report.llm_mode || "off"),
  );
  left.append(meta);
  banner.append(left);

  const gaugeWrap = el("div", "gauge-wrap");
  gaugeWrap.setAttribute("role", "img");
  gaugeWrap.setAttribute("aria-label", t("riskScore") + ": " + score + " / 100");
  const gauge = el("div", "gauge");
  const mask = el("div", "gauge-mask");
  mask.style.width = (100 - score) + "%";
  gauge.append(mask);
  gaugeWrap.append(
    el("div", "gauge-score", score + " / 100"), gauge,
    el("div", "gauge-label", t("riskScore")),
  );
  banner.append(gaugeWrap);
  root.append(banner);

  if (report.summary) root.append(el("p", "summary", report.summary));

  /* evidence */
  root.append(el("h3", "section-title", t("evidence")));
  const evidence = Array.isArray(report.evidence) ? report.evidence : [];
  if (!evidence.length) {
    root.append(el("p", "empty", t("noEvidence")));
  } else {
    const list = el("ul", "evidence-list");
    for (const item of evidence) {
      const li = el("li", "evidence-item");
      li.append(el("span", "evidence-points",
        "+" + (Number(item.points) || 0) + " " + t("points")));
      const body = el("div");
      body.append(
        el("div", "evidence-agent", item.agent || ""),
        el("div", "evidence-title", item.title || item.code || ""),
      );
      if (item.detail) body.append(el("div", "evidence-detail", item.detail));
      li.append(body);
      list.append(li);
    }
    root.append(list);
  }

  /* agents */
  const agents = Array.isArray(report.agents) ? report.agents : [];
  if (agents.length) {
    root.append(el("h3", "section-title", t("agents")));
    const grid = el("div", "agent-grid");
    for (const agent of agents) {
      const card = el("div", "agent-card");
      const aScore = Math.max(0, Math.min(100, Number(agent.score) || 0));
      card.append(el("h4", null, String(agent.agent || "").replace(/_/g, " ")));
      const bar = el("div", "agent-bar" + (aScore >= 65 ? " hot" : aScore >= 35 ? " warm" : ""));
      const fill = el("div");
      fill.style.width = aScore + "%";
      bar.append(fill);
      card.append(bar);
      card.append(el("div", "agent-meta",
        t("agentScore") + ": " + aScore + " / 100 · " + t("confidence") + ": " +
        Math.round((Number(agent.confidence) || 0) * 100) + "%"));
      const notes = Array.isArray(agent.notes) ? agent.notes : [];
      if (notes.length) {
        const ul = el("ul", "agent-notes");
        notes.forEach((n) => ul.append(el("li", null, n)));
        card.append(ul);
      }
      grid.append(card);
    }
    root.append(grid);
  }

  /* LLM opinions */
  root.append(el("h3", "section-title", t("opinions")));
  const opinions = Array.isArray(report.llm_opinions) ? report.llm_opinions : [];
  if (!opinions.length) {
    root.append(el("p", "empty", t("noOpinions")));
  } else {
    for (const op of opinions) {
      const card = el("div", "opinion-card");
      card.append(el("h4", null,
        (op.provider || "") + (op.model ? " · " + op.model : "")));
      if (op.error) {
        card.append(el("p", "opinion-error", op.error));
      } else {
        card.append(el("div", "agent-meta",
          verdictWord(op.verdict) + " · " + t("riskScore") + ": " +
          (Number(op.score) || 0) + " / 100 · " + t("confidence") + ": " +
          Math.round((Number(op.confidence) || 0) * 100) + "%"));
        const reasons = Array.isArray(op.reasons) ? op.reasons : [];
        if (reasons.length) {
          const ul = el("ul");
          reasons.forEach((r) => ul.append(el("li", null, r)));
          card.append(ul);
        }
      }
      root.append(card);
    }
  }

  /* indicators */
  const indicators = report.indicators && typeof report.indicators === "object"
    ? Object.entries(report.indicators).filter(([, v]) =>
        v !== null && v !== undefined && !(Array.isArray(v) && !v.length))
    : [];
  if (indicators.length) {
    root.append(el("h3", "section-title", t("indicators")));
    const dl = el("dl", "indicators");
    for (const [key, value] of indicators) {
      dl.append(el("dt", null, key.replace(/_/g, " ")));
      const dd = el("dd");
      const values = Array.isArray(value) ? value : [value];
      values.forEach((v, i) => {
        if (i) dd.append(document.createTextNode(", "));
        dd.append(el("code", null,
          typeof v === "object" ? JSON.stringify(v) : String(v)));
      });
      dl.append(dd);
    }
    root.append(dl);
  }

  $("download-btn").disabled = false;
  $("print-btn").disabled = false;
  $("download-html-btn").disabled = !currentCaseId;
}

/* ---------------- history ---------------- */
function loadHistory() {
  try {
    const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) { return []; }
}

function saveHistory(label, report) {
  const items = loadHistory();
  items.unshift({ at: new Date().toISOString(), label, report });
  localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 30)));
  renderHistory();
}

function renderHistory() {
  const list = $("history-list");
  const items = loadHistory();
  list.textContent = "";
  $("history-empty").hidden = items.length > 0;
  items.forEach((item) => {
    const li = el("li");
    const btn = el("button", "history-item");
    btn.type = "button";
    const verdict = (item.report && item.report.verdict) || "unknown";
    btn.append(el("span", "history-badge " + verdict,
      (Number(item.report && item.report.score) || 0) + " · " + verdictWord(verdict)));
    btn.append(el("span", "history-label", item.label || "—"));
    const when = new Date(item.at);
    btn.append(el("span", "history-time",
      isNaN(when) ? "" : when.toLocaleString(lang === "ar" ? "ar" : "en")));
    btn.addEventListener("click", () => {
      currentReport = item.report;
      currentCaseId = (item.report && item.report.case_id) || null;
      currentLabel = item.label || "";
      renderReport(item.report);
      $("results-heading").scrollIntoView({ behavior: "smooth", block: "start" });
    });
    li.append(btn);
    list.append(li);
  });
}


/* ---------------- server case history ---------------- */
async function loadServerHistory() {
  try {
    const [casesRes, statsRes] = await Promise.all([
      fetch("/v1/cases?limit=30"), fetch("/v1/stats"),
    ]);
    if (casesRes.ok) serverCases = (await casesRes.json()).cases || [];
    if (statsRes.ok) serverStats = await statsRes.json();
  } catch (_) { /* server history is optional; local history still works */ }
  renderServerHistory();
}

function renderServerHistory() {
  const strip = $("stats-strip");
  if (!strip) return;
  strip.textContent = "";
  if (serverStats) {
    const by = serverStats.by_verdict || {};
    const chips = [
      ["", serverStats.total || 0, t("statsTotal")],
      ["phishing", by.phishing || 0, verdictWord("phishing")],
      ["suspicious", by.suspicious || 0, verdictWord("suspicious")],
      ["benign", by.benign || 0, verdictWord("benign")],
    ];
    for (const [cls, value, label] of chips) {
      const chip = el("span", "stat-chip" + (cls ? " " + cls : ""));
      chip.append(el("strong", null, value),
                  document.createTextNode(label));
      strip.append(chip);
    }
  }
  const list = $("server-history-list");
  list.textContent = "";
  $("server-history-empty").hidden = serverCases.length > 0;
  for (const item of serverCases) {
    const li = el("li", "case-row");
    const btn = el("button", "history-item");
    btn.type = "button";
    btn.append(el("span", "history-badge " + item.verdict,
      item.score + " · " + verdictWord(item.verdict)));
    btn.append(el("span", "history-label",
      "#" + item.id + " · " + (item.summary || item.input_kind || "")));
    const when = new Date(item.created_at);
    btn.append(el("span", "history-time",
      isNaN(when) ? "" : when.toLocaleString(lang === "ar" ? "ar" : "en")));
    btn.addEventListener("click", () => openServerCase(item.id));
    const actions = el("span", "case-actions");
    const htmlBtn = el("button", "btn btn-ghost", t("htmlReport"));
    htmlBtn.type = "button";
    htmlBtn.addEventListener("click", () => downloadHtmlReport(item.id));
    const delBtn = el("button", "btn btn-ghost", t("deleteCase"));
    delBtn.type = "button";
    delBtn.addEventListener("click", async () => {
      await fetch("/v1/cases/" + item.id, { method: "DELETE" })
        .catch(() => null);
      loadServerHistory();
    });
    actions.append(htmlBtn, delBtn);
    li.append(btn, actions);
    list.append(li);
  }
}

async function openServerCase(caseId) {
  try {
    const res = await fetch("/v1/cases/" + caseId);
    if (!res.ok) throw new Error(String(res.status));
    const data = await res.json();
    currentReport = data.report;
    currentCaseId = data.id;
    currentLabel = data.summary || "";
    renderReport(data.report);
    $("results-heading").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showError(t("requestFailed") + ": " + err.message);
  }
}

function downloadHtmlReport(caseId) {
  const id = caseId || currentCaseId;
  if (!id) return;
  const link = document.createElement("a");
  link.href = "/v1/cases/" + id + "/report.html?lang=" + lang;
  link.download = "phishguard-case-" + id + ".html";
  document.body.append(link);
  link.click();
  link.remove();
}


/* ---------------- SOC overview (integrations / graph / feedback) ------- */
async function loadSoc() {
  const intList = $("integrations-list");
  if (!intList) return;
  try {
    const res = await fetch("/v1/integrations/status");
    if (res.ok) {
      const data = await res.json();
      intList.textContent = "";
      $("integrations-empty").hidden = (data.providers || []).length > 0;
      for (const provider of data.providers || []) {
        const li = el("li", "case-row");
        li.append(el("span", "history-badge " +
          (provider.configured ? "benign" : "suspicious"),
          provider.configured ? t("configured") : t("unconfigured")));
        li.append(el("span", "history-label", provider.name));
        intList.append(li);
      }
    }
  } catch (_) { /* panel degrades gracefully */ }
  try {
    const [graphRes, campRes] = await Promise.all([
      fetch("/v1/graph"), fetch("/v1/campaigns"),
    ]);
    const strip = $("graph-summary");
    strip.textContent = "";
    let shown = false;
    if (graphRes.ok) {
      const graph = await graphRes.json();
      const nodes = (graph.nodes || []).length;
      const edges = (graph.edges || []).length;
      for (const [value, label] of [[nodes, t("graphNodes")],
                                    [edges, t("graphEdges")]]) {
        const chip = el("span", "stat-chip");
        chip.append(el("strong", null, value),
                    document.createTextNode(label));
        strip.append(chip);
      }
      shown = true;
    }
    const campList = $("campaigns-list");
    campList.textContent = "";
    if (campRes.ok) {
      const data = await campRes.json();
      for (const campaign of data.campaigns || []) {
        const li = el("li", "case-row");
        li.append(el("span", "history-label",
          campaign.id + " · " + (campaign.size || campaign.cases || "")));
        campList.append(li);
      }
      shown = shown || (data.campaigns || []).length > 0;
    }
    $("graph-empty").hidden = shown;
  } catch (_) { $("graph-empty").hidden = false; }
  try {
    const res = await fetch("/v1/evaluation/feedback");
    if (res.ok) {
      const data = await res.json();
      const strip = $("feedback-summary");
      strip.textContent = "";
      const chips = [[data.labelled_cases || 0, t("labelledCases")]];
      if (data.precision !== null && data.precision !== undefined) {
        chips.push([data.precision, "precision"], [data.recall, "recall"]);
      }
      for (const [value, label] of chips) {
        const chip = el("span", "stat-chip");
        chip.append(el("strong", null, value),
                    document.createTextNode(label));
        strip.append(chip);
      }
    }
  } catch (_) { /* optional panel */ }
}


/* ---------------- SOC incidents ---------------- */
let currentIncidentId = null;

function incidentError(message) {
  const node = $("incident-error");
  if (!node) return;
  node.hidden = !message;
  node.textContent = message || "";
}

async function incidentApi(path, options) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...(options || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || t("incidentFailed"));
  return data;
}

async function loadIncidents() {
  const list = $("incidents-list");
  if (!list) return;
  try {
    const data = await incidentApi("/v1/incidents?limit=50");
    const incidents = data.incidents || [];
    list.textContent = "";
    $("incidents-empty").hidden = incidents.length > 0;
    for (const incident of incidents) {
      const li = el("li", "case-row");
      li.append(el("span", "history-badge " +
        (incident.severity === "critical" || incident.severity === "high"
          ? "phishing" : incident.severity === "medium"
            ? "suspicious" : "benign"), incident.severity));
      const open = el("button", "btn btn-ghost",
        "#" + incident.id + " " + incident.title + " · " + incident.status +
        (incident.assignee ? " · " + incident.assignee : ""));
      open.type = "button";
      open.addEventListener("click", () => openIncident(incident.id));
      li.append(open);
      list.append(li);
    }
  } catch (_) { $("incidents-empty").hidden = false; }
}

async function openIncident(id) {
  try {
    const incident = await incidentApi("/v1/incidents/" + id);
    currentIncidentId = id;
    $("incident-detail").hidden = false;
    $("incident-detail-title").textContent =
      "#" + incident.id + " " + incident.title;
    const meta = $("incident-detail-meta");
    meta.textContent = "";
    for (const [value, label] of [
      [incident.status, t("incidentStatus")],
      [incident.severity, t("incidentSeverity")],
      [incident.assignee || "—", t("incidentAssignee")],
      [incident.sla_due_at || "—", t("incidentSla")],
    ]) {
      const chip = el("span", "stat-chip");
      chip.append(el("strong", null, value), document.createTextNode(label));
      meta.append(chip);
    }
    $("incident-assign").value = incident.assignee || "";
    const data = await incidentApi("/v1/incidents/" + id + "/timeline");
    const timeline = $("incident-timeline");
    timeline.textContent = "";
    for (const event of data.timeline || []) {
      const li = el("li", "case-row");
      li.append(el("span", "history-label",
        (event.ts || "") + " · " + (event.event_type || "") +
        " · " + (event.actor || "") + " — " + (event.detail || "")));
      timeline.append(li);
    }
    incidentError("");
  } catch (err) { incidentError(err.message); }
}

async function onCreateIncident(event) {
  event.preventDefault();
  try {
    const incident = await incidentApi("/v1/incidents", {
      method: "POST",
      body: JSON.stringify({
        title: $("incident-title").value.trim(),
        severity: $("incident-severity").value,
        assignee: $("incident-assignee").value.trim() || null,
        description: $("incident-description").value.trim(),
      }),
    });
    $("incident-title").value = "";
    $("incident-description").value = "";
    await loadIncidents();
    await openIncident(incident.id);
  } catch (err) { incidentError(err.message); }
}

async function incidentAction(path, options) {
  if (!currentIncidentId) return;
  try {
    await incidentApi("/v1/incidents/" + currentIncidentId + path, options);
    await loadIncidents();
    await openIncident(currentIncidentId);
  } catch (err) { incidentError(err.message); }
}

/* ---------------- actions ---------------- */
function downloadReport() {
  if (!currentReport) return;
  const blob = new Blob([JSON.stringify(currentReport, null, 2)],
    { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "phishguard-report-" +
    new Date().toISOString().replace(/[:.]/g, "-") + ".json";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

document.addEventListener("DOMContentLoaded", () => {
  applyLanguage(lang);
  $("analyse-form").addEventListener("submit", onSubmit);
  $("clear-btn").addEventListener("click", () => {
    fillForm({});
    showError("");
  });
  $("lang-toggle").addEventListener("click", () =>
    applyLanguage(lang === "ar" ? "en" : "ar"));
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      fillForm(SAMPLES[btn.getAttribute("data-sample")] || {});
      showError("");
    });
  });
  $("download-btn").addEventListener("click", downloadReport);
  $("download-html-btn").addEventListener("click",
    () => downloadHtmlReport());
  $("refresh-server-btn").addEventListener("click", loadServerHistory);
  const socBtn = $("refresh-soc-btn");
  if (socBtn) socBtn.addEventListener("click", loadSoc);
  const incBtn = $("refresh-incidents-btn");
  if (incBtn) incBtn.addEventListener("click", loadIncidents);
  const incForm = $("incident-form");
  if (incForm) incForm.addEventListener("submit", onCreateIncident);
  $("incident-transition-btn").addEventListener("click", () =>
    incidentAction("/transition", { method: "POST",
      body: JSON.stringify({ status: $("incident-status").value }) }));
  $("incident-assign-btn").addEventListener("click", () =>
    incidentAction("", { method: "PATCH",
      body: JSON.stringify({
        assignee: $("incident-assign").value.trim() || null }) }));
  $("incident-escalate-btn").addEventListener("click", () =>
    incidentAction("/escalate", { method: "POST",
      body: JSON.stringify({ status: "escalated", note: "" }) }));
  $("incident-note-btn").addEventListener("click", () => {
    const detail = $("incident-note").value.trim();
    if (detail) incidentAction("/timeline", { method: "POST",
      body: JSON.stringify({ event_type: "evidence", detail }) })
      .then(() => { $("incident-note").value = ""; });
  });
  loadIncidents();
  loadServerHistory();
  loadSoc();
  $("print-btn").addEventListener("click", () => window.print());
  $("clear-history-btn").addEventListener("click", () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });
});
