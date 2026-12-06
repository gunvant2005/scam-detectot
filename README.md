# ScamShield

**ScamShield** is a calm, explainable digital scam and phishing risk assessor. Users can paste suspicious SMS/WhatsApp messages, emails, website URLs, offers/prizes, or social-engineering attempts to receive a `0–100` risk score, clear signal explanations, and safe next steps—without ever opening or fetching submitted links.

> **Important:** ScamShield provides an automated risk assessment, **not** definitive proof. Always verify high-stakes requests through trusted independent channels.

---

## Key Capabilities

- **Five Input Categories:** Message, Email, Website/Link, Offer, and Social Engineering.
- **Explainable Scoring (`0–100`):** Categorizes results as **Low signals** (`0–29`), **Caution** (`30–64`), or **High risk** (`65–100`).
- **Tactic Detection:**
  - Urgency and account-suspension/legal threats
  - Requests for passwords, OTPs, PINs, CVVs, or recovery codes (with false-positive protection for legitimate `"we will never ask"` notices)
  - Suspicious payments (gift cards, cryptocurrency, wire transfers, advance/clearance fees)
  - Fake prizes, refunds, grants, and guaranteed-income job offers
  - Impersonation of banks, government agencies, couriers, brands, managers, or CEOs
  - Secrecy, policy bypassing, and migration to WhatsApp/Telegram/Signal
  - Remote-access software and screen-sharing requests (AnyDesk, TeamViewer, Quick Assist, etc.)
- **Post-Interaction Recovery Flow ("I clicked / replied / paid"):**
  - Appears automatically on **Caution** and **High risk** verdicts.
  - Multi-select interaction intake (`Clicked a suspicious link`, `Entered a password`, `Shared OTP, PIN, CVV, or recovery code`, `Downloaded a file or app`, `Installed remote-access software`, `Sent money / crypto / gift-card code`, `Replied with personal information`, or `Only viewed the message; took no action`).
  - Severity-aware prioritization (`Critical` -> `High` -> `Medium` -> `Low`), including immediate warnings against follow-up "recovery fees".
  - Six-step interactive **Safety checklist** with live progress bar.
  - Optional country selector powered by a separate data file ([reportingConfig.js](public/recovery/reportingConfig.js)) with generic reporting guidance and no invented government URLs.
  - Browser-only incident notes (`localStorage`) with automatic redaction of card/account numbers, passwords, OTPs, PINs, CVVs, recovery codes, and seed phrases, plus local `.txt` export.
- **Optional Screenshot & Image Analysis:**
  - Accepts **PNG, JPG, and WEBP** only (verified by magic bytes, `<= 4 MB`, `<= 4096×4096`).
  - Strips EXIF, XMP, and text metadata in memory before OCR/Vision analysis and never stores uploads by default.
  - Shows a pre-upload privacy reminder to redact sensitive credentials/QR payment details.
  - Displays extracted OCR text for user review and correction before running the local risk engine.
  - Optional Vision AI extracts only structured scam tactics (fake logos, payment QR codes, urgency banners, guaranteed-profit claims, impersonation, visual links) and strictly prohibits facial recognition or identity claims.
- **Pure Static URL Inspection (Zero Network Requests):**
  - Raw IPv4, IPv6, decimal/hex IP URLs
  - Punycode (`xn--`) and non-ASCII homoglyph domains
  - `@` userinfo and backslash authority obfuscation
  - Look-alike / typosquatted domains & brand-in-subdomain spoofing
  - Deep subdomain hierarchies, high-abuse TLDs, URL shorteners, and open-redirect query targets
  - Trusted official domain allowlist with strict dot-boundary matching

---

## 10-Minute Architecture & Developer Guide

Follow this map to understand the entire application quickly:

1. **Entry & HTTP Layer ([src/server.js](src/server.js)):** Serves static assets from `public/`, applies strict CSP & security headers, enforces `ALLOWED_ORIGINS` CORS / cross-origin CSRF validation, rate-limits endpoints, measures API latency, and exposes `/api/health`, `/api/ready`, `/api/metrics`, `/api/assess`, `/api/image/extract`, and `/api/feedback`.
2. **Types & Config ([src/contracts.js](src/contracts.js), [src/config.js](src/config.js), [src/env.js](src/env.js)):** Centralizes JSDoc contracts checked via `npm run typecheck` (`tsc --noEmit`) plus startup env validation.
3. **Configurable Local Risk Engine ([src/engine/](src/engine/riskEngine.js)):**
   - [riskConfig.js](src/engine/riskConfig.js) — Single source of truth for severity weights, compound tactic bonuses, score caps, thresholds (`0–29` Low signals, `30–64` Caution, `65–100` High risk), and reputation cache limits.
   - [rules.js](src/engine/rules.js) — ReDoS-safe pattern rules and context-aware impersonation checks.
   - [urlAnalyzer.js](src/engine/urlAnalyzer.js) & [trustedDomains.js](src/engine/trustedDomains.js) — Purely lexical static URL inspection with strict official-domain matching (zero DNS/HTTP requests).
   - [recommendations.js](src/engine/recommendations.js) — Non-click actionable next steps.
4. **Services ([src/services/](src/services/assessmentService.js)):**
   - [assessmentService.js](src/services/assessmentService.js) — Reuses extracted candidate URLs once across local rules, SSRF-safe external URL reputation ([urlReputation.js](src/services/urlReputation.js) + SHA-256 [reputationCache.js](src/services/reputationCache.js)), optional AI ([aiAnalyzer.js](src/services/aiAnalyzer.js)), and latency telemetry ([metrics.js](src/services/metrics.js)).
   - [imageProcessor.js](src/services/imageProcessor.js) & [imageAnalyzer.js](src/services/imageAnalyzer.js) — Pure-Node binary PNG/JPEG/WEBP EXIF/XMP stripper + user-reviewed OCR/Vision tactics extraction (no facial recognition or default retention).
5. **Validation & Middleware ([src/middleware/](src/middleware/validateInput.js)):** Size-limited JSON/multipart parsing ([validateInput.js](src/middleware/validateInput.js)), per-client rate limiting ([rateLimiter.js](src/middleware/rateLimiter.js)), and opt-in feedback moderation ([feedbackModeration.js](src/middleware/feedbackModeration.js)).
6. **Utilities ([src/utils/](src/utils/security.js)):** Shared redaction (`redactSensitiveText`), URL defanging ([security.js](src/utils/security.js)), SSRF/HTTPS validation ([endpointValidation.js](src/utils/endpointValidation.js)), and key-redacting JSON logger ([logger.js](src/utils/logger.js)).
7. **Frontend (`public/`):** Vanilla ES modules with zero bundler (`app.js`, `recovery/`, `feedback/`, `image/`, `i18n/`) supporting WCAG 2.2 AA accessibility, live screen-reader announcements, keyboard navigation, high contrast, reduced motion, simple-language mode, and multilingual copy.

---

## Setup & Running Locally

### Prerequisites
- **Node.js 20+** (verified on Node.js 24)

### Install & Start
```bash
npm install
npm run prepare:hooks   # Enables .githooks/pre-commit locally
npm start
```
Then open `http://127.0.0.1:3000` in your browser.

### Optional AI Enrichment (`OPENAI_API_KEY` / `OPENAI_MODEL`)
ScamShield works completely offline with **zero external API keys** via its local rule engine. To enable optional server-side OpenAI contextual enrichment:

1. Copy `.env.example` to `.env` (or export environment variables):
   ```env
   OPENAI_API_KEY=your_openai_api_key_here
   OPENAI_MODEL=gpt-4o-mini
   ```
2. Start the server with `npm start`.
3. If `OPENAI_API_KEY` is omitted, or if the OpenAI request fails, times out, or returns malformed output, ScamShield automatically falls back to the local explainable rule engine.

---

## Testing, Linting & Quality Gates

### Unit & API Integration Tests
```bash
npm test              # Runs tests/unit/*.test.js and tests/integration/*.test.js
npm run test:coverage # Prints line/branch/function coverage table
```
Covers the local risk engine, URL parser edge cases, AI prompt-injection/fallback handling, SSRF/reputation transient retry & cache logic, env/validation edge cases, live HTTP malformed/oversized/rate-limit/timeout integration paths, latency metrics, screenshot EXIF stripping, and recovery prioritization.

### Linting, Formatting, Typechecking & Pre-Commit Hook
```bash
npm run lint          # ESLint static rules across src/, public/, scripts/, tests/
npm run format:check  # Prettier formatting consistency check
npm run typecheck     # TypeScript checkJs verification over JSDoc contracts
npm run prepare:hooks # Configures .githooks/pre-commit
```

### End-to-End & Accessibility Tests (Playwright + Axe)
```bash
# On CI or fresh machines without Chrome installed:
npx playwright install chromium

npm run test:e2e
```
Runs Chromium E2E journeys across desktop, `320px`/`375px` mobile viewports, full keyboard-only workflows, live screen-reader summary assertions, network/error states, and automated **WCAG 2.2 AA** `@axe-core/playwright` scans.

### Full Local Release Gate
```bash
npm run test:all      # lint + format:check + typecheck + check:security + test + evaluate + test:e2e
```

### Production, Threat Model & Beta Governance
- [DEPLOYMENT.md](DEPLOYMENT.md) — Docker build/run, health (`/api/health`), readiness (`/api/ready`), anonymized telemetry (`/api/metrics`), environment validation, and reverse-proxy hardening.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Security assumptions, SSRF/DNS-rebinding defenses, prompt-injection controls, and privacy boundaries.
- [docs/PRIVACY_POLICY.md](docs/PRIVACY_POLICY.md) & [docs/TERMS_AND_DISCLAIMER.md](docs/TERMS_AND_DISCLAIMER.md) — Draft privacy policy, beta terms, and non-proof disclaimer.
- [docs/DATA_RETENTION_POLICY.md](docs/DATA_RETENTION_POLICY.md) — Transient memory and local/opt-in retention rules.
- [docs/INCIDENT_RESPONSE_RUNBOOK.md](docs/INCIDENT_RESPONSE_RUNBOOK.md) — Key-rotation, provider-outage, and abuse-response playbooks.
- [docs/SECURITY_CONTACT_AND_DISCLOSURE.md](docs/SECURITY_CONTACT_AND_DISCLOSURE.md) — Security contact setup and responsible disclosure policy.

### SonarQube & Snyk Integration
- `sonar-project.properties` configures source/test paths and exclusions for SonarQube.
- `.snyk` and `.github/workflows/ci.yml` configure Snyk Open Source/Code checks and CI pipelines.

---

## Security & Privacy Notes

1. **No Link Fetching:** Submitted URLs are parsed purely lexically in memory (`new URL()` + `node:net` format validation). The server and browser **never** connect to, resolve DNS for, or fetch submitted URLs.
2. **Zero Storage by Default:** Submitted content is processed transiently in memory and is never persisted to disk, databases, browser storage, or server logs.
3. **Never Paste Real Secrets:** UI reminders and server checks warn users never to paste real passwords, OTPs, PINs, CVVs, recovery codes, or full account numbers.
4. **Prompt-Injection Defense:** Pasted content is treated strictly as untrusted data wrapped in randomized per-request boundary delimiters, validated against a strict JSON schema, and prevented from lowering deterministic high-risk rule scores.
5. **No Unsafe Link Advice:** Both local recommendations and AI output filters enforce that users are never told to click, open, or visit submitted links; extracted URLs are displayed defanged (`hxxps://...[.]...`) without `<a>` tags.
6. **Zero Runtime Dependencies:** The server uses only built-in Node.js modules (`node:http`, `node:net`, `node:fs`, `node:path`, `node:crypto`), minimizing supply-chain exposure.
7. **Rate Limiting & Production Hardening:**
   - Built-in fixed-window rate limiter defaults to 30 requests/minute per IP (`RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW_MS`) and includes an extension interface (`InMemoryRateLimitStore`) for swapping in Redis in multi-instance deployments.
   - Strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on API routes.
   - In production, terminate TLS (HTTPS) at a reverse proxy/load balancer and set `TRUST_PROXY=true` only when behind a trusted proxy that overwrites `X-Forwarded-For`.
