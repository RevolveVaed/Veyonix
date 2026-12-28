# 09 — External Email Provider Qualification (`EXT-06`)

**Workstream:** G — External Email Qualification  
**Gate ID:** `EXT-06`  
**Status:** **`BLOCKED`**

---

## 1. Live Host Capability Probe

Executed on `2026-12-23T07:22:00Z`:

- `ENV_SMTP=UNSET` (no authorized staging SMTP host/credentials configured)
- `ENV_RESEND=UNSET` (no authorized Resend sandbox API key configured)

Local unit verification (`Tier0DZodAndMailQualification.test.ts`, `3` mail transport tests) already proved TLSv1.2+ CA verification, `AUTH PLAIN`, MIME UTF-8 dot-stuffing, timeout/disconnect handling, 4xx retry vs 5xx permanent classification, and Resend HTTPS/retry contracts against a local TLS mock server — **but that is NOT real external provider delivery**.

---

## 2. Exact Staging Closure Procedure

1. Provision a dedicated staging sending domain (e.g., `mail.staging.veyonix.example`) with valid **SPF**, **DKIM**, and **DMARC** DNS records (`dig TXT` captured as evidence).
2. Inject staging credentials via secret manager (`MAIL_PROVIDER=smtp` with `SMTP_HOST`, `SMTP_PORT=587`/`465`, `SMTP_USER`, `SMTP_PASS`, `SMTP_SECURE=true`, OR `MAIL_PROVIDER=resend` with `RESEND_API_KEY`). **Never commit credentials into the repository.**
3. Trigger real user registration on staging (`POST /api/v1/auth/register`) for a controlled sandbox mailbox:
   - Verify Worker `email` queue derives token via HMAC (`DEF-018` — zero plaintext verification tokens in Redis), sends email over TLS, updates `email_verifications.deliveryStatus = 'SENT'`, and logs ONLY `emailVerificationId`, `userId`, `provider`, `messageId`.
   - Confirm inbox receipt passes SPF/DKIM/DMARC authentication headers and verification link activates account once (single-use).
   - Trigger bounce/5xx test address and verify `deliveryStatus = 'FAILED'` with sanitized `lastError` and zero secret leakage in worker logs.
