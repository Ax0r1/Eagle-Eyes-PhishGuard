# Eagle-Eyes PhishGuard — Chrome extension

A bilingual (Arabic/English, RTL-aware) Manifest V3 extension that checks
the current tab for phishing. It uses the local Eagle-Eyes-PhishGuard API
for full multi-agent analysis and falls back to a built-in offline
heuristic check when the API is not running. No external resources are
loaded, and the suspicious URL is never fetched by the extension itself.

## Install (load unpacked)

1. Start the local API (from the repository root):

   ```bash
   pip install -e '.[api]'
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

2. Open `chrome://extensions` in Chrome (or any Chromium browser).
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select this `extension/` folder.
5. Pin the extension, open any website, and click the 🦅 icon.

The popup analyses the current tab automatically. Use **Check again**
after navigating, the language toggle for Arabic/English, and
**Settings** to change the API base URL (default `http://127.0.0.1:8000`,
stored in `chrome.storage.local`).

## How it works

- **Online mode:** the popup sends
  `POST {apiBase}/v1/analyse` with `{"url": ..., "network_checks": true}`
  and renders the verdict, risk score, explainable evidence and
  recommended action returned by the multi-agent backend.
- **Offline mode:** if the API is unreachable (not running, timeout,
  error), the service worker scores the URL structure locally — brand
  lookalikes including UAE banks, delivery, telecom and government
  brands, typosquats, IP hosts, `@`-hidden hosts, punycode, URL
  shorteners, risky TLDs, deep subdomains and credential-themed paths.
  The popup labels this clearly as offline mode, because a structural
  check alone is weaker than the full analysis.
- **Warning banner:** a content script asks the service worker for the
  offline score of every page you open and shows a dismissible red
  banner (Arabic or English, following your browser language) when the
  score is 50 or higher. Dismissing it hides it for that site for the
  rest of the browser session.
- **Badge:** the toolbar icon shows the offline risk score when it is
  35 or higher.

## Permissions — and why each is needed

| Permission | Why |
| --- | --- |
| `activeTab` | Read the current tab's URL when you click the extension, so it can be analysed. No access to other tabs. |
| `storage` | Remember your API base URL and language choice. |
| `host_permissions: http://127.0.0.1/*`, `http://localhost/*` | Talk to your local Eagle-Eyes-PhishGuard API. Nothing is sent to any remote server by default. |
| `optional_host_permissions: http(s)://*/*` | Only requested, for the exact origin you type, if you point the extension at a non-local API in Settings. Never granted silently. |
| Content script on `http(s)://*/*` | Needed to warn you on a phishing page itself, before you type credentials. It reads only the page URL, sends it only to the extension's own service worker, and reads no page content, form data or keystrokes. |

## Privacy

- Analysis runs on your machine. In online mode the tab URL goes to your
  own local API; in offline mode it never leaves the browser.
- No analytics, no tracking, no remote code, no external fonts or CDNs.
- The extension never submits forms, never enters credentials, and never
  fetches the suspicious page.

## Files

| File | Role |
| --- | --- |
| `manifest.json` | Manifest V3 declaration and permissions |
| `background.js` | Service worker: offline heuristic engine + badge |
| `content.js` | In-page warning banner for high-risk URLs |
| `popup.html` / `popup.css` / `popup.js` | Bilingual popup UI, API client, settings |
