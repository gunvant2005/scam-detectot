# ScamShield Privacy Policy (Controlled Beta Draft)

> **Draft notice:** Review and finalize legal entity details, jurisdiction, and contact address with legal counsel before public launch.

## 1. Summary

ScamShield is built around data minimization:
- Submitted text and URLs are analyzed transiently in memory and are **not** stored on the server by default.
- Submitted URLs are **never** opened, fetched, or crawled by ScamShield.
- Recovery notes, safety checklist progress, accessibility preferences, and default feedback ratings stay in your browser's `localStorage` unless you choose to export or explicitly share feedback.

## 2. Information Processed

1. **Assessment Inputs (`POST /api/assess`):**
   - Processed transiently in memory to compute rule-based and lexical URL signals.
   - If optional AI enrichment (`OPENAI_API_KEY`) or external URL reputation (`URL_REPUTATION_PROVIDER`) is enabled by the operator, sanitized submission text (for AI) or a validated public URL (for reputation) is sent strictly to those configured server-side providers.
   - ScamShield never sends raw user-submitted text or URLs to operational server logs.
2. **Operational Telemetry (`GET /api/metrics`):**
   - Collects only anonymized aggregate counts and bounded latency statistics (total assessments, category counts, AI fallback rates, reputation lookup error/timeout counts, API/analysis latency distributions, and feedback rating counts). Zero message content, raw URLs, or personal data are stored in telemetry.
3. **Browser-Local Data:**
   - Incident recovery notes (`scamshield_recovery_state_v1`), local feedback (`scamshield_feedback_v1`), and accessibility preferences (`scamshield_a11y_prefs_v1`) remain solely on your device.
   - Sensitive patterns (card/account number runs, labeled passwords, OTPs, PINs, CVVs, recovery codes, seed phrases) are automatically redacted before saving locally or exporting `.txt` files.
4. **Optional Feedback Submissions (`POST /api/feedback`):**
   - Sent to the server **only** if you explicitly check consent.
   - Original assessed text is excluded unless you check a second explicit opt-in box, and automated moderation redacts obvious sensitive numbers/secrets before handling.

## 3. Data Never Collected Intentionally

Do not enter passwords, OTPs, PINs, CVVs, recovery codes, government ID numbers, or full bank account numbers.

## 4. User Controls & Contact

- You can clear local notes, feedback, and browser preferences at any time via the UI (**Delete local notes**) or browser site-data settings.
- Operator privacy contact: `[INSERT_PRIVACY_EMAIL_AND_ENTITY_BEFORE_PUBLIC_LAUNCH]`
