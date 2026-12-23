// Real test suite for the browser-edition evidence framework.
// Run: node scripts/test_site_analyzer.mjs
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { analyse, analysePhone, parseFeed } = require("../docs/site.js");

// expect: "phishing" | "suspicious" | "guarded" | "benign"; min: minimum score.
const CASES = [
  // ---- Fake / phishing links (must score HIGH, red) ----
  ["brand lure url only", { url: "https://emiratesnbd-secure-login.example.top/verify", text: "" }, "phishing", 85],
  ["brand lure + arabic msg", { url: "https://emiratesnbd-secure-login.example.top/verify/account", text: "عاجل: سيتم إغلاق حسابك خلال 24 ساعة، أدخل الرمز وكلمة المرور" }, "phishing", 100],
  ["brand in subdomain", { url: "https://emiratesnbd.com.secure-verify.xyz/login", text: "" }, "phishing", 85],
  ["adpolice fake fines", { url: "https://adpolice-fines.example.top/pay/verify", text: "URGENT pay your traffic fine now" }, "phishing", 85],
  ["salik fake pay", { url: "https://salik-fines-pay.example.top/pay", text: "" }, "phishing", 65],
  ["typosquat leet paypa1", { url: "https://paypa1-secure-login.xyz/verify", text: "" }, "phishing", 65],
  ["typosquat edit distance", { url: "https://emiratesnbd-login.com/signin", text: "" }, "phishing", 65],
  ["punycode homograph", { url: "https://xn--emiratesnbd-9we.com/login", text: "" }, "phishing", 65],
  ["at-trick userinfo", { url: "https://www.emiratesnbd.com@evil-host.xyz/login", text: "" }, "phishing", 65],
  ["ip host login", { url: "http://185.220.10.4/login/verify", text: "" }, "phishing", 65],
  ["unknown credential page", { url: "https://secure-account-verify.xyz/login", text: "" }, "phishing", 65],
  ["shortener + lure", { url: "https://bit.ly/3xYz", text: "URGENT your account will be closed, verify and pay the fee now" }, "phishing", 85],
  ["redirect param lure", { url: "https://promo.example.xyz/?redirect=https://evil.example.top/login", text: "claim your prize" }, "phishing", 65],
  ["deep subdomain brand", { url: "https://login.secure.verify.adcb.example.top/auth", text: "" }, "phishing", 65],
  ["uaepass fake", { url: "https://uaepass-renewal.example.online/verify", text: "انتهاء الهوية، جدد الآن" }, "phishing", 85],
  ["dubaipolice fake", { url: "https://dubaipolice-fine-pay.example.site/pay", text: "" }, "phishing", 65],
  ["mashreq fake kyc", { url: "https://mashreq-kyc-update.example.icu/login", text: "update your details, account locked" }, "phishing", 85],
  ["nonstandard port login", { url: "https://secure-verify-account.xyz:8443/login", text: "" }, "phishing", 65],
  // ---- Scam messages ----
  ["salik arabic sms", { url: "", text: "سالك: لديك مخالفة مرورية غير مدفوعة بقيمة 450 درهم. ادفع الرسوم الحين قبل ما تتضاعف الغرامة: https://salik-fines-pay.example.top/pay" }, "phishing", 100],
  ["otp ask + urgency", { url: "", text: "URGENT: send us the OTP code immediately to confirm your identity" }, "phishing", 65],
  ["otp ask arabic", { url: "", text: "عاجل أدخل الرمز وكلمة المرور خلال 24 ساعة" }, "phishing", 65],
  ["prize scam", { url: "", text: "Congratulations you won 50000 AED claim your prize now" }, "phishing", 65],
  ["prize arabic", { url: "", text: "مبروك ربحت 100000 درهم استلم جائزتك الحين" }, "phishing", 65],
  ["bank freeze + link", { url: "", text: "Your account frozen. Update your details now: https://bank-secure.example.xyz/login" }, "phishing", 65],
  ["delivery fee scam", { url: "", text: "Your package is held, pay the customs fee: https://emiratespost-fee.example.top/pay" }, "phishing", 65],
  ["job scam gmail", { url: "", text: "وظيفة شاغرة راتب 6000 درهم بدون خبرة، أرسل سيرتك إلى chocoalal8876@gmail.com" }, "suspicious", 35],
  ["task scam whatsapp", { url: "", text: "Work from home, daily tasks, like and earn 500 AED. Contact us on WhatsApp now" }, "suspicious", 35],
  ["investment doubling", { url: "", text: "Crypto investment: double your money, guaranteed profit. Transfer now" }, "phishing", 65],
  ["utility disconnection", { url: "", text: "سيتم قطع الكهرباء اليوم، ادفع الفاتورة غير مدفوعة فوراً" }, "phishing", 65],
  ["telecom points", { url: "", text: "نقاطك بتخلص اليوم، استبدلها الحين قبل الانتهاء" }, "phishing", 65],
  ["fear police threat", { url: "", text: "Dubai Police: legal action and arrest unless you pay the traffic fine immediately" }, "phishing", 65],
  ["shortener alone", { url: "https://bit.ly/3xYzAbc", text: "" }, "suspicious", 35],
  ["otp ask alone", { url: "", text: "Send us the OTP code to confirm your identity" }, "suspicious", 35],
  // ---- Hard negatives (must stay benign < 35) ----
  ["legit bank site", { url: "https://www.emiratesnbd.com/en/personal-banking", text: "Your monthly statement is ready in the app." }, "benign", 0],
  ["legit otp delivery", { url: "", text: "Your OTP is 482913. Do not share it with anyone. The bank will never ask for it." }, "benign", 0],
  ["legit otp arabic", { url: "", text: "رمز التحقق الخاص بك هو 482913. لا تشارك الرمز مع أي شخص." }, "benign", 0],
  ["official salik notice", { url: "https://www.salik.ae", text: "Your Salik balance is low. Recharge through the official app." }, "benign", 0],
  ["official police awareness", { url: "https://www.adpolice.gov.ae", text: "Abu Dhabi Police awareness: we will never ask for your OTP or password. Report scams via Aman 8002626." }, "benign", 0],
  ["plain login page", { url: "https://example.com/login", text: "" }, "benign", 0],
  ["normal delivery notice", { url: "", text: "Your order has been delivered. Thank you for shopping with us." }, "benign", 0],
  ["legit dewa site", { url: "https://www.dewa.gov.ae/en/consumer", text: "View your bill in the DEWA app." }, "benign", 0],
  ["legit etisalat", { url: "https://www.etisalat.ae/en/index.jsp", text: "Your monthly bill is ready." }, "benign", 0],
  ["empty input", { url: "", text: "" }, "benign", 0],
  ["neutral message", { url: "", text: "Meeting moved to 3pm tomorrow, see you there." }, "benign", 0],
  // ---- v3: QR / quishing ----
  ["qr fake bank payload", { qrPayload: "https://emiratesnbd-secure-login.example.top/verify" }, "phishing", 85],
  ["qr salik payload", { qrPayload: "https://salik-fines-pay.example.top/pay" }, "phishing", 65],
  ["qr wifi payload", { qrPayload: "WIFI:T:WPA;S:FreeAirportWiFi;P:12345678;;" }, "suspicious", 35],
  ["qr payment payload", { qrPayload: "bitcoin:bc1qexampleaddress?amount=0.5" }, "suspicious", 35],
  ["qr legit official", { qrPayload: "https://www.adpolice.gov.ae" }, "benign", 0],
  // ---- v3: phone checker ----
  ["phone official 999", { phone: "999" }, "benign", 0],
  ["phone official rakta", { phone: "8001700" }, "benign", 0],
  ["phone official aman intl", { phone: "+9718002626" }, "benign", 0],
  ["phone unverified uae mobile", { phone: "+971 50 246 8135" }, "guarded", 15],
  ["phone premium callback", { phone: "+19005550199" }, "suspicious", 35],
  ["phone helpline lookalike", { phone: "9991234567" }, "phishing", 65],
  ["phone unknown uae prefix", { phone: "0512349876" }, "guarded", 0],
  ["phone repeated padding", { phone: "+971501111111" }, "guarded", 0],
  // ---- v3: threat-feed import ----
  ["feed match domain", { url: "https://known-bad.example.top/login", feed: parseFeed("# feed\nknown-bad.example.top\nhttps://other-bad.example.xyz/x,2026-01-01") }, "phishing", 65],
  ["feed no match legit", { url: "https://www.emiratesnbd.com/en", feed: parseFeed("known-bad.example.top") }, "benign", 0],
];

let pass = 0;
const rows = [];
for (const [name, input, expect, min] of CASES) {
  const r = analyse(input);
  const ok = expect === "benign"
    ? r.verdict === "benign" && r.score < 35
    : expect === "guarded"
      ? r.verdict === "guarded" && r.score >= min && r.score < 35
        && r.action === "warn"
      : r.verdict === expect && r.score >= min;
  // No verdict without evidence: positives need evidence items,
  // negatives need a performed-checks list.
  const evidenced = expect === "benign"
    ? r.checks.length >= 2
    : r.evidence.length >= 1 && r.evidence.every(
        (e) => e.code && e.category && e.ref && e.whyEn && e.whyAr);
  const good = ok && evidenced;
  if (good) pass++;
  rows.push(`${good ? "PASS" : "FAIL"}  ${name.padEnd(28)} expect=${expect}>=${min}  got=${r.verdict} ${r.score} conf=${r.confidence}% ev=${r.evidence.length}`);
}
console.log(rows.join("\n"));
const phoneChecks = [
  ["analysePhone 999 benign", analysePhone("999").verdict === "benign" && analysePhone("999").score === 0 && analysePhone("999").action === "allow"],
  ["analysePhone 8002626 benign", analysePhone("8002626").verdict === "benign" && analysePhone("8002626").score === 0],
  ["analysePhone random mobile guarded unverified", (() => { const r = analysePhone("0502468135"); return r.verdict === "guarded" && r.score === 15 && r.action === "warn" && r.evidence.some((e) => e.code === "unverified_number" && e.category === "phone"); })()],
  ["analysePhone premium suspicious 60", analysePhone("+19005550199").verdict === "suspicious" && analysePhone("+19005550199").score === 60],
  ["parseFeed csv+txt", parseFeed("a.example.top\nhttps://b.example.xyz/x,2026").has("b.example.xyz")],
];
for (const [name, ok] of phoneChecks) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}`);
  if (ok) pass++;
}
console.log(`\n${pass}/${CASES.length + phoneChecks.length} passed`);
process.exit(pass === CASES.length + phoneChecks.length ? 0 : 1);
