"use strict";
/*
 * Content script: asks the service worker for an offline score of this
 * page's URL and, if it is high, shows a dismissible bilingual warning
 * banner. It reads nothing from the page and sends nothing anywhere —
 * only location.href goes to the extension's own background worker.
 */

(function () {
  const BANNER_ID = "eagle-eyes-phishguard-banner";
  const DISMISS_KEY = "eagle-eyes-phishguard-dismissed";

  try {
    if (sessionStorage.getItem(DISMISS_KEY) === location.hostname) return;
  } catch (_err) { /* storage may be unavailable; banner still works */ }

  chrome.runtime.sendMessage(
    { type: "offline-check", url: location.href },
    (result) => {
      if (chrome.runtime.lastError || !result || result.score < 50) return;
      if (document.getElementById(BANNER_ID)) return;

      const arabic = (navigator.language || "").toLowerCase().startsWith("ar");
      const banner = document.createElement("div");
      banner.id = BANNER_ID;
      banner.setAttribute("role", "alert");
      banner.dir = arabic ? "rtl" : "ltr";
      banner.style.cssText = [
        "position:fixed", "top:0", "left:0", "right:0", "z-index:2147483647",
        "background:#b3261e", "color:#fff", "padding:12px 16px",
        "font:15px/1.5 system-ui,sans-serif", "display:flex",
        "align-items:center", "gap:12px",
        "box-shadow:0 2px 8px rgba(0,0,0,.35)",
      ].join(";");

      const text = document.createElement("span");
      text.style.flex = "1";
      text.textContent = arabic
        ? `تحذير Eagle-Eyes PhishGuard: هذا الموقع يبدو احتيالياً `
          + `(درجة الخطر ${result.score}/100). لا تُدخل كلمة المرور أو رمز التحقق.`
        : `Eagle-Eyes PhishGuard warning: this site looks like phishing `
          + `(risk ${result.score}/100). Do not enter your password or OTP.`;

      const close = document.createElement("button");
      close.type = "button";
      close.textContent = arabic ? "إغلاق" : "Dismiss";
      close.style.cssText = [
        "background:transparent", "color:#fff", "border:1px solid #fff",
        "border-radius:6px", "padding:4px 12px", "cursor:pointer",
        "font:inherit",
      ].join(";");
      close.addEventListener("click", () => {
        try { sessionStorage.setItem(DISMISS_KEY, location.hostname); }
        catch (_err) { /* ignore */ }
        banner.remove();
      });

      banner.append(text, close);
      (document.body || document.documentElement).prepend(banner);
    },
  );
})();
