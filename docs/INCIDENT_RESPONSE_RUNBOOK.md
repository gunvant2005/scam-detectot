# ScamShield Incident-Response Runbook

## 1. Severity Levels & Triage

- **SEV-1 (Critical):** Suspected secret/API key leak (`OPENAI_API_KEY`, `URL_REPUTATION_API_KEY`, `METRICS_TOKEN`), SSRF bypass, XSS vulnerability, or unauthorized access to opted-in feedback storage.
- **SEV-2 (High):** Sustained abuse/DDoS exhausting rate limits, external provider outage causing elevated errors, or spike in false negatives/false positives (`>10%` feedback shift).
- **SEV-3 (Medium):** Single-component degradation, UI accessibility regression, or non-critical CI gate warning.

## 2. Immediate Response Playbooks

### A. Suspected API Key or Token Exposure
1. Immediately revoke and rotate the exposed key (`OPENAI_API_KEY`, `URL_REPUTATION_API_KEY`, or `METRICS_TOKEN`) in the upstream provider dashboard and deployment secrets manager.
2. Redeploy or restart ScamShield instances with the new secret; verify `OPENAI_API_KEY` or `URL_REPUTATION_API_KEY` is absent from logs and browser bundles.
3. Audit upstream provider billing/usage logs for anomalous spikes during the exposure window.

### B. External AI or URL Reputation Provider Failure / Abuse
1. Inspect `GET /api/metrics` (`analysisModes.aiFallbackRate`, `reputation.timeouts`, `reputation.errors`) and `GET /api/ready`.
2. To isolate immediately without downtime:
   - Unset `OPENAI_API_KEY` (forces clean local rule-only operation).
   - Set `URL_REPUTATION_PROVIDER=disabled`.
3. Confirm `/api/assess` continues serving `local_rules` verdicts within latency SLA.

### C. Feedback Spam / Moderation Bypass or Abuse Spike
1. Tighten `RATE_LIMIT_MAX` and `FEEDBACK_RATE_LIMIT_MAX`, or set `ENABLE_FEEDBACK_ENDPOINT=false` temporarily to disable `POST /api/feedback`.
2. Verify no feedback content is exposed via any public endpoint (ScamShield maintains no public database by design).

### D. False-Positive / Defamation Escalation
1. Confirm ScamShield returns only heuristic risk assessments with explicit non-proof disclaimers and never publishes `"confirmed scam"` listings.
2. Reproduce the reported false positive locally via `tests/unit/riskEngine.test.js` and `evaluation/dataset.json`, add a regression test, and deploy a calibrated rule/trusted-domain update.

### E. Rollback Procedure
1. Revert to the previous verified container image tag (`docker run ... scamshield:<previous-tag>`).
2. Re-verify `GET /api/ready` (`200 OK`) and smoke-test `/api/assess`.
