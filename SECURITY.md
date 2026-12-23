# Security Policy

Eagle-Eyes-PhishGuard is a defensive analysis tool. It must never be used
to create or send phishing content, harvest credentials, or access systems
without authorisation.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private
vulnerability reporting for this repository instead of opening a public
issue. Never include live API keys, personal data, or real victim data in a
report; use synthetic examples such as `example.top` domains.

## Handling secrets

- Provider keys come only from environment variables (see `.env.example`).
- Keys are never logged, returned by the API, or written to disk by the app.
- Only redacted evidence is sent to an LLM provider.

## Analysing suspicious content safely

- The core never fetches a suspicious URL, submits a form, or executes an
  attachment. Attachment analysis is static metadata and hashing only.
- Treat any future live-fetch adapter as hostile-input handling: block
  private/loopback/link-local addresses, re-validate every redirect, cap
  response size and time, and run it isolated from internal networks.
