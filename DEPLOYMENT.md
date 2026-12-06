# ScamShield Deployment Guide

## 1. Local & Container Quick Start

### Node.js Direct
```bash
npm ci --omit=dev
npm start
```

### Vercel Serverless Deployment
ScamShield includes [`vercel.json`](vercel.json) and exports a lazy `default` request handler in [`src/server.js`](src/server.js) (`export default handler`), allowing zero-config deployment on Vercel without binding a port at module load.
- Static assets under `public/` are included cleanly and receive CSP + anti-clickjacking headers on CDN responses.
- Configure any optional secrets (`OPENAI_API_KEY`, `URL_REPUTATION_PROVIDER`, `URL_REPUTATION_API_KEY`, `METRICS_TOKEN`, `ALLOWED_ORIGINS`) in **Vercel Project Settings -> Environment Variables**.

### Docker Container
```bash
docker build -t scamshield:1.0.0 .
docker run -d \
  --name scamshield \
  -p 3000:3000 \
  -e HOST=0.0.0.0 \
  -e PORT=3000 \
  -e STRICT_CONFIG=true \
  scamshield:1.0.0
```
*(Pass `OPENAI_API_KEY` and/or `URL_REPUTATION_PROVIDER` + `URL_REPUTATION_API_KEY` via your container runtime secret store when enabling optional integrations—never bake `.env` files into images.)*

## 2. Health, Readiness & Monitoring Endpoints

- **Liveness:** `GET /api/health` — returns service status and boolean integration readiness (never exposes secrets).
- **Readiness:** `GET /api/ready` — validates configuration (`validateEnvConfig`) and verifies static frontend assets are readable; returns `200` when ready or `503` if misconfigured.
- **Anonymized Telemetry:** `GET /api/metrics` — returns aggregate counters (`assessments`, `analysisModes.aiFallbackRate`, `reputation.timeouts`, `reputation.errors`, `feedback.falsePositiveRate`, `feedback.falseNegativeRate`, `errors`). Set `METRICS_TOKEN` in production to require `Authorization: Bearer <token>`. Zero raw user text or URLs are recorded.

## 3. Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Listening HTTP port (`1–65535`) |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in containers) |
| `STRICT_CONFIG` | `false` | Exit non-zero at startup if env config validation reports errors |
| `TRUST_PROXY` | `false` | Set `true` only behind a trusted reverse proxy rewriting `X-Forwarded-For` |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Rate-limiter window in milliseconds |
| `RATE_LIMIT_MAX` | `30` | Max `/api/assess` requests per IP per window |
| `FEEDBACK_RATE_LIMIT_MAX` | `20` | Max `/api/feedback` requests per IP per window |
| `ENABLE_FEEDBACK_ENDPOINT` | `true` | Enable or disable `POST /api/feedback` |
| `OPENAI_API_KEY` | unset | Optional server-side OpenAI enrichment key |
| `OPENAI_MODEL` | `gpt-4o-mini` | OpenAI model name |
| `OPENAI_TIMEOUT_MS` | `12000` | OpenAI API request timeout |
| `URL_REPUTATION_PROVIDER` | `disabled` | `disabled`, `google_safe_browsing`, `virustotal`, or `custom_json` |
| `URL_REPUTATION_API_KEY` | unset | Server-side threat-intel provider API key |
| `URL_REPUTATION_ENDPOINT` | provider default | HTTPS threat-intel API endpoint (required for `custom_json`) |
| `URL_REPUTATION_TIMEOUT_MS` | `4000` | External reputation lookup timeout |

## 4. Production Hardening Checklist

1. **Terminate TLS (HTTPS) at the Edge:** Place Nginx, Caddy, Cloudflare, or an AWS/GCP load balancer in front of ScamShield with HSTS enabled.
2. **Distributed Rate Limiting:** Implement the `{ increment(key, windowMs) }` store contract in [rateLimiter.js](src/middleware/rateLimiter.js) backed by Redis when running multiple replicas.
3. **Feedback Storage Pipeline:** Wire the `onFeedback` hook in `createAppServer({ onFeedback })` to an encrypted, access-controlled review queue if persisting opted-in feedback.
4. **CI Security Gates:** Configure `SONAR_TOKEN` / `SONAR_HOST_URL` and `SNYK_TOKEN` secrets in GitHub Actions to run [ci.yml](.github/workflows/ci.yml) on every pull request.
