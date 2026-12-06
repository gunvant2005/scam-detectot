# Security Contact Process & Responsible Disclosure Policy

## 1. Security Contact Process

Before opening ScamShield to external beta testers or the public, configure and publish an active security contact channel:
- Security email / intake form: `[INSERT_SECURITY_CONTACT_EMAIL_OR_FORM_BEFORE_LAUNCH]`
- Optional PGP key fingerprint: `[INSERT_PGP_FINGERPRINT_OR_REMOVE]`
- Recommended standard route: publish `/.well-known/security.txt` (RFC 9116) once the contact address and expiration date are finalized.

## 2. Responsible Disclosure Guidelines

We welcome good-faith security research on ScamShield:
- **In scope:** ScamShield web application endpoints (`/api/assess`, `/api/feedback`, `/api/health`, `/api/ready`, `/api/metrics`), SSRF/URL normalization bypasses, XSS/CSP bypasses, prompt-injection bypasses, and secret exposure.
- **Out of scope:** Denial-of-service / volumetric load attacks against live environments, automated brute-force spamming of `/api/feedback`, social engineering of operators, and third-party upstream providers (OpenAI, threat-intel vendors).
- **Safe harbor:** Please avoid accessing or modifying other users' data (ScamShield stores no assessment history on the server by default), avoid automated traffic floods, and allow reasonable remediation time before public disclosure.

## 3. Target Response Timelines

- **Initial acknowledgment:** Within `2 business days`
- **Triage & severity assessment:** Within `5 business days`
- **Fix target for Critical/High issues:** Within `7–14 days`, followed by coordinated disclosure
