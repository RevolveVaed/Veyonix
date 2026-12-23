# 06 — External Email Provider Qualification Sign-Off

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** E — Real External Email Provider Qualification  
**Live External Provider Delivery (SMTP TLS Relay / Resend API):** **`BLOCKED`** (No sandbox provider credentials in environment)  
**Local TLSv1.2+ CA-Verified SMTP & Resend HTTP Mock Verification:** **`PASS`** (Verified in Tier 0D; regression-checked in Tier 0E)

---

## 1. Environment Credential Check

Host environment probe at mission start verified zero external mail sandbox credentials configured:

- `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `RESEND_API_KEY`, `SENDGRID_API_KEY`, `AWS_SES_*`: **ALL UNSET**.
- Per safety rules, no fake external credentials were invented and no unverified third-party relay was called.

---

## 2. Verified Email Delivery Architecture & Local Transport Evidence

The email verification and transactional delivery pipeline ([MailTransport.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/shared/mail/MailTransport.ts), [VerificationTokenService.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/identity/infrastructure/services/VerificationTokenService.ts), [worker-runtime.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/workers/worker-runtime.ts)) already satisfies all local security and reliability controls:

1. **Zero Plaintext Tokens in Redis/BullMQ (`DEF-017`):** Verification tokens are generated as `256-bit` CSPRNG secrets, hashed (`SHA-256`) into PostgreSQL `email_verifications` (`tokenHash`, `tokenNonce`, `deliveryStatus`, `deliveryAttempts`, `deliveredAt`, `lastError`), and NEVER placed in Redis job payloads or logs.
2. **Delivery-State Reconciliation (`DEF-017`):** Worker transitions `PENDING → SENT` on transport acceptance or `PENDING → FAILED` (with redacted `lastError`) on terminal failure, and never silently reports delivered when transport fails.
3. **Hardened SMTP & Resend Transport (`T0D-MAIL-001` & `T0D-MAIL-002`):**
   - Bounded socket idle/read timeouts on SMTP prevent worker hang on mid-session drops.
   - `5xx` permanent SMTP rejections (e.g., `550 5.1.1 User unknown`, `535 Auth failed`) are classified non-retryable (`UnrecoverableError` in BullMQ), while `4xx` transient errors retry with exponential backoff.
   - Error messages scrub `Bearer ...` tokens and `AUTH PLAIN ...` base64 credentials before writing to `email_verifications.lastError` or Pino logs.
   - Verified locally in Tier 0D against a real ephemeral X.509 CA + TLSv1.2+ mock SMTP server (`STARTTLS` + `AUTH PLAIN` + certificate verification) and a local HTTP Resend mock (`200`, `422` non-retryable, `500` retryable).

---

## 3. Blocked External Sandbox Qualification Checklist

Before enrolling real Scaler pilot administrators or sending real institutional verification emails, execute this checklist against a real staging SMTP relay (e.g., Postmark, AWS SES, Google Workspace SMTP relay) or Resend sandbox domain:

| #    | External Mail Gate                                                                                                        | Status        | Pass Criterion                                                                                                                                     |
| ---- | ------------------------------------------------------------------------------------------------------------------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| M-01 | DNS authentication (`SPF`, `DKIM`, `DMARC` `p=quarantine` or `p=reject`) on sending domain (e.g. `mail.veyonix.<domain>`) | **`BLOCKED`** | `dig TXT` confirms valid SPF/DKIM/DMARC records; test message passes SPF/DKIM/DMARC alignment in recipient headers.                                |
| M-02 | Live TLS-verified `SMTP` (`SMTP_SECURE=true`, port `465` or `587` STARTTLS) or `RESEND` API delivery                      | **`BLOCKED`** | Registration triggers real email arrival in staging inbox within 30s; `email_verifications.deliveryStatus = 'SENT'` and `deliveredAt IS NOT NULL`. |
| M-03 | Verification link round-trip & single-use invalidation                                                                    | **`BLOCKED`** | Clicking link verifies user, enables login; second click fails with `400`; raw token absent from worker logs and BullMQ Redis keys.                |
| M-04 | Real provider hard-bounce / invalid recipient (`550`) handling                                                            | **`BLOCKED`** | Provider `5xx` marks `deliveryStatus = 'FAILED'` without infinite BullMQ retry loop; credentials redacted in `lastError`.                          |
| M-05 | Real provider rate-limit (`429` / `451`) retry recovery                                                                   | **`BLOCKED`** | Transient error backs off and succeeds on retry; BullMQ metrics increment cleanly.                                                                 |
