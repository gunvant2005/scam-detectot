# ScamShield Data-Retention Policy

## 1. Retention Schedule

| Data Category | Storage Location | Default Retention | Notes |
| --- | --- | --- | --- |
| **Assessed message / URL text** | Server RAM only | **0 seconds** (discarded after HTTP response) | Never written to disk, database, or logs. |
| **Operational telemetry counters** | Server RAM (`/api/metrics`) | Process lifetime (or metrics scrape interval) | Strictly aggregate counts; zero message text, URLs, or IPs. |
| **Rate-limiter IP buckets** | Server RAM (or Redis) | Window duration (`RATE_LIMIT_WINDOW_MS`, default `60s`) | Auto-expires and prunes stale entries. |
| **Recovery notes, checklist & local feedback** | User's browser `localStorage` | Until cleared by user | Never uploaded; sensitive tokens automatically redacted before save/export. |
| **Opted-in server feedback (`POST /api/feedback`)** | In-memory log event by default; operator queue if `onFeedback` wired | Metadata: max 90 days recommended; opted-in text: max 30 days after triage | Only stored if operator connects `onFeedback` storage; never published publicly. |

## 2. Deletion & Redaction Controls

- Browser storage can be deleted immediately using **Delete local notes** or clearing browser site storage.
- If `onFeedback` persistence is enabled in production, enforce automated TTL expiry (`<= 30 days` for opted-in text) and scrub PII/credentials prior to storage.
