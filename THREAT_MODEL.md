# ScamShield Threat Model & Security Assumptions

## 1. System Overview & Trust Boundaries

ScamShield evaluates untrusted text, emails, offers, and URLs submitted by users without ever connecting to user-submitted destinations.

- **Untrusted Input Boundary (`POST /api/assess`, `POST /api/image/extract`, `POST /api/feedback`):**
  - All user-submitted text, images, and URLs are treated strictly as untrusted data.
  - Enforced controls: JSON/multipart `Content-Type` requirement, `24 KB` JSON (`6 MB` image request) ceiling, `8,000`-character input cap, ASCII control-byte filtering, strict schema validation, strict CORS `ALLOWED_ORIGINS` + `Origin`/`Sec-Fetch-Site` cross-origin blocking (`403 FORBIDDEN_ORIGIN`), `256 KB` API response ceiling, and per-IP rate limiting (including `/api/metrics`).
- **Browser UI Boundary (`public/`):**
  - Strict Content-Security-Policy (`default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'`).
  - Zero `innerHTML` / `outerHTML` / `eval` sinks; all rendered text uses `textContent`.
  - Extracted URLs are defanged (`hxxps://...[.]...`) inside `<code>` tags—never rendered as clickable `<a>` links.
  - Recovery notes and default feedback are stored exclusively in browser `localStorage` with automatic credential/card redaction.
- **Server-to-Provider Outbound Boundary (`aiAnalyzer.js`, `urlReputation.js`, `imageAnalyzer.js`):**
  - Optional OpenAI, OCR/Vision, and URL-reputation calls occur strictly server-side using environment variables (`OPENAI_API_KEY`, `OCR_API_KEY`, `URL_REPUTATION_API_KEY`) and enforce HTTPS non-private endpoints + `redirect: 'manual'`.
  - Reputation verdicts may be cached briefly in memory (`5` minutes, bounded `500` entries) keyed by SHA-256 hash of `provider:normalizedUrl`—never storing failed lookups or user text.
  - Provider secrets are never sent to the browser or written to logs.

## 2. Key Threats & Mitigations

| Threat | Mitigation |
| --- | --- |
| **SSRF / Internal Network Probing** | The server never visits submitted URLs. `normalizeUrlForReputation()` rejects non-HTTP(S) schemes (`file:`, `data:`, `javascript:`), embedded credentials, private/loopback/link-local/CGNAT/metadata IPv4 & IPv6 ranges, `localhost`, and `.local`/`.internal` hostnames. |
| **DNS Rebinding** | ScamShield performs zero DNS lookups on user-submitted URLs. Configured provider endpoints must be HTTPS and non-private, and outbound provider requests set `redirect: 'manual'` (rejecting `3xx` redirects). |
| **Prompt Injection against Optional AI** | Submissions are wrapped in randomized per-request boundary delimiters (`UNTRUSTED_SUBMISSION_<nonce>`), system instructions forbid obeying embedded commands, outputs undergo JSON schema + unsafe-advice filtering, and AI cannot downgrade deterministic local or malicious-reputation risk scores. |
| **XSS from Malicious Payloads** | All user strings and signals are rendered via `document.createElement` + `.textContent`, backed by `CSP` (`script-src 'self'`) and `X-Content-Type-Options: nosniff`. |
| **Accidental Credential Persistence / Logging** | UI banners warn users not to enter passwords/OTPs/PINs/CVVs/card numbers; `redactSensitiveNotes()` scrubs obvious secrets before `localStorage` saving or `.txt` export; `createLogger()` blocks `content`, `rawUrl`, `notes`, `headers`, and API-key fields from logs; `/api/feedback` discards content unless `includeContent === true` and `consentGiven === true`. |
| **Availability / Abuse** | Per-IP fixed-window rate limits protect `/api/assess` and `/api/feedback`, paired with `15s` request timeouts and `24 KB` body caps. |

## 3. Security Assumptions

- In production, ScamShield sits behind a TLS-terminating reverse proxy/load balancer that sets HTTPS headers and overwrites `X-Forwarded-For` cleanly if `TRUST_PROXY=true`.
- Multi-instance deployments replace `InMemoryRateLimitStore` with a shared Redis store.
- Operators configure only trusted HTTPS endpoints for `URL_REPUTATION_ENDPOINT` and manage secrets via a secrets manager rather than committed `.env` files.
