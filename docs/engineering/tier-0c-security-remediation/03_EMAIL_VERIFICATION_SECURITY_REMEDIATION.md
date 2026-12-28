# 03 — Email Verification Security Remediation (`DEF-018`)

**Status:**

- Token derivation, Redis/DB secret removal, org binding, idempotent BullMQ worker & local real TCP SMTP verification: **Fixed and verified**
- Production external SMTP / Resend relay delivery: **Blocked by external infrastructure** (not executed against a real external mail provider)

---

## 1. Root Cause

Previously, email verification had no real outbound mail transport wired into the BullMQ `EMAIL` worker, lacked explicit organization binding on `email_verifications`, lacked delivery state tracking/retry idempotency, and risked leaking plaintext verification tokens or raw recipient email PII into Redis job payloads or structured error strings.

---

## 2. Implemented Remediation

- **Database Migration (`20261221000000_tier0c_security_remediation/migration.sql` & `schema.prisma`):**
  - Added `organizationId` (nullable FK to `organizations(id)` `ON DELETE SET NULL` with index), `tokenNonce`, `deliveryStatus` (default `'PENDING'`), `deliveryAttempts` (default `0`), `deliveredAt`, and `lastError` to `email_verifications`.
- **Cryptographic Token Derivation (`apps/backend/src/modules/identity/infrastructure/services/VerificationTokenService.ts`):**
  - Uses CSPRNG `tokenNonce` + HKDF-SHA256 key derivation + HMAC-SHA256 deterministic token computation bound to `(verificationId, userId, organizationId, nonce)`.
  - Verifies tokens with constant-time hash comparison (`verificationTokenMatchesHash`).
  - Zero plaintext tokens are stored in PostgreSQL or Redis.
- **Zero-Secret Queue Contract (`apps/backend/src/queues/index.ts`):**
  - Introduced discriminated union `EmailVerificationJobData` carrying ONLY `{ kind: 'email-verification', emailVerificationId, userId, organizationId, correlationId }`.
  - Uses deterministic `jobId: verify-${emailVerificationId}` for deduplication.
  - Enforces runtime guard `assertNoPlaintextSecretsInEmailPayload` rejecting keys such as `verificationToken`, `rawToken`, `token`, `resetToken`, `password`, and `passwordHash`.
- **Fail-Closed Mail Transports (`apps/backend/src/shared/mail/MailTransport.ts`):**
  - Zero-dependency RFC 5321 `SmtpMailTransport` (using Node built-in `net`/`tls`) with CRLF/NUL header-injection rejection (`assertNoHeaderInjection`), dot-stuffing, MIME UTF-8 encoding, and configurable timeouts.
  - `ResendMailTransport` for HTTPS API delivery.
  - Fail-closed `UnconfiguredMailTransport` (never logs plaintext tokens or fakes success).
  - `sanitizeMailError()` strips query tokens, bearer secrets, and long hex strings (`>=32` chars) before DB persistence or logging.
- **Use Cases & Controller:**
  - `RegisterUser.usecase.ts`: Stores `organizationId`, `tokenNonce`, `tokenHash`, `deliveryStatus: 'PENDING'`, and dispatches `dispatchEmailVerification(...)` with zero secrets.
  - `VerifyEmail.usecase.ts` & `AuthController.ts` & `auth.dto.ts`: Accepts optional `organizationId`, enforces organization binding against `email_verifications.organizationId`, checks active organization membership, and emits org-scoped audit logs.
- **Real BullMQ `EMAIL` Worker (`apps/backend/src/workers/worker-runtime.ts`):**
  - Verifies `userId` and `organizationId` match DB record; skips idempotently if already `usedAt`, `isEmailVerified`, or `deliveryStatus === 'SENT'`; marks `EXPIRED` if expired; re-derives token via HKDF+HMAC and checks hash match before sending; records `SENT`/`FAILED`, `deliveryAttempts`, `deliveredAt`, and sanitized `lastError`.
  - Logs only non-secret operational metadata (`jobId`, `emailVerificationId`, `userId`, `provider`, `messageId`).
  - Added `closeQueues?: boolean` option to `WorkerRuntimeOptions` (default `true` for standalone `worker.ts`) caught during E2E testing when embedding a worker alongside the API process.

---

## 3. Verification Evidence

- **Unit Tests (`Tier0CSecurityRemediation.test.ts` — part of `69/69` passed):** Covers HKDF+HMAC determinism, wrong-org mismatch, wrong-nonce mismatch, constant-time hash verification, `sanitizeMailError` redaction, SMTP CRLF injection rejection, and `dispatchEmailVerification` secret-key rejection.
- **E2E Test (`Tier0CRemediation.e2e.test.ts` — `DEF-018` PASSED in `724ms`, part of `72/72` E2E passed):**
  - Spawns a real local TCP mock RFC 5321 SMTP server on an ephemeral port.
  - Registers a user via `POST /api/v1/auth/register`.
  - Confirms `email_verifications` stores `organizationId` and 32-hex `tokenNonce`.
  - Inspects BullMQ job data AND Redis `*bull:email*` hashes confirming **zero** plaintext token and **zero** raw email address exist in Redis.
  - Verifies real TCP SMTP delivery, `deliveryStatus === 'SENT'`, and extracts delivered token.
  - Re-enqueues a duplicate verification job and confirms strict idempotency (`smtp.messages` length stays `1`).
  - Rejects wrong `organizationId` (`401`), accepts matching `organizationId` (`200`), and rejects token replay (`401`).
  - Registers a second user with `UnconfiguredMailTransport` and confirms `deliveryStatus === 'FAILED'`, `deliveryAttempts >= 1`, and sanitized `lastError` with zero hex secrets.
- **Remaining Gap:** Real external SMTP relay (TLS + AUTH PLAIN) and Resend HTTPS API calls remain **Blocked by external infrastructure** (no live external provider credentials in local/test env).
