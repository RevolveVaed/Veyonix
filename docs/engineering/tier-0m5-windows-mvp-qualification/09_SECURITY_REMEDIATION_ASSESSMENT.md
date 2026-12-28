# Tier 0M.5 — 09: Critical Security & MVP Remediation Assessment (Workstreams F1, F2, F3)

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `F (Section 7)`  
**Date:** `2026-12-28`  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Commit Implementing F1 Remediation:** `e8c90cad8361e109ef527db84b23e0c241ae88a7` (`fix(security): move browser access token to memory and harden refresh csrf`)
- **Runtime Verification Environment:** Node `v22.24.0`, pnpm `9.15.9`, `PostgreSQL 18.6`, `Redis 8.0.6`, Vite `6.3.5`, Headless `Chrome/150.0.7871.181`, `rustc 1.100.1`.

---

## 2. Workstream F1 — Browser Access-Token Security (`P1-2`) — **REMEDIATED & VERIFIED**

### 2.1 Threat Model & Root Cause

Previously (`apps/frontend/src/core/api/client.ts:34`), the React SPA persisted the bearer JWT (`veyonix_access_token`), user profile JSON (`veyonix_user`), and organization ID (`veyonix_org_id`) in `window.localStorage`, even though the backend already issued `veyonix_refresh` as an `HttpOnly; SameSite=Strict; Path=/api/v1/auth` cookie (`apps/backend/src/config/security.ts:34-43`). Storing access JWTs in `localStorage` exposed active sessions to trivial exfiltration by any XSS payload or malicious browser extension.

Simply moving BOTH access and refresh tokens into cookies would introduce CSRF exposure across every state-changing endpoint unless paired with CSRF tokens on every mutating route. Keeping the short-lived access JWT strictly in JS module memory (sent via `Authorization: Bearer ...`, immune to ambient-cookie CSRF) while using the `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth` refresh cookie ONLY for `POST /api/v1/auth/refresh` with explicit CSRF origin/fetch-metadata verification gives optimal defense against both XSS persistence and CSRF.

### 2.2 Exact Changes Implemented (6 Files in Commit `e8c90ca`)

1. **`apps/frontend/src/core/api/client.ts`:**
   - Replaced `localStorage` token/profile persistence with module-scoped JS memory (`inMemoryAccessToken`, `inMemoryUser`, `inMemoryOrgId`).
   - Added automatic legacy key purge (`purgeLegacySensitiveStorage()`) wiping `veyonix_access_token`, `veyonix_user`, `veyonix_org_id`, `token`, `authToken`, `orgId`, and `user` from both `localStorage` and `sessionStorage`.
   - Retained ONLY a non-secret boolean hint (`veyonix_session_active = '1'`) and cross-tab sync signal (`veyonix_auth_event` + `BroadcastChannel('veyonix_auth')`).
   - Added `restoreSessionFromCookie()` sending `POST /api/v1/auth/refresh` with `credentials: 'include'` and custom header `X-Requested-With: Veyonix` (single-flight deduplicated).
2. **`apps/frontend/src/core/auth/AuthContext.tsx`:**
   - Rehydrates memory-only access tokens cleanly across F5 page reloads via `restoreSessionFromCookie()` when `hasSessionHint()` is set; fails closed and purges hint on `401`/`403`.
   - Synchronizes logout and login across browser tabs via both `BroadcastChannel('veyonix_auth')` and `window.addEventListener('storage', ...)`.
3. **`apps/backend/src/modules/identity/presentation/controllers/AuthController.ts`:**
   - Added defense-in-depth CSRF guard on cookie-authenticated `POST /api/v1/auth/refresh`:
     - Rejects `Sec-Fetch-Site: cross-site` with HTTP `403` (`CSRF_REJECTED`).
     - Validates `Origin` against same-host origin or `securityConfig.cors.origins`, rejecting untrusted origins with HTTP `403` (`CSRF_REJECTED`) WITHOUT consuming or rotating the refresh token family.
4. **`apps/backend/src/bootstrap/plugins.ts`:**
   - Added `'X-Requested-With'` to CORS `allowedHeaders`.
5. **`apps/backend/tests/e2e/identity/Auth.e2e.test.ts`:**
   - Added regression E2E test verifying `403 CSRF_REJECTED` on `Sec-Fetch-Site: cross-site` and untrusted `Origin`, and `200` on allowlisted origin + `X-Requested-With: Veyonix`.
6. **`apps/frontend/tests/frontend-runtime.test.tsx`:**
   - Added 2 regression tests (`T0M5-F1`) verifying zero JWTs/PII reach `localStorage`/`sessionStorage`, legacy keys are purged, and `restoreSessionFromCookie()` sends `X-Requested-With: Veyonix` and fails closed on `403`.

- **WebSocket Audit Confirmed:** `apps/frontend/src` opens zero browser WebSocket connections (`/ws/v1/agent` is strictly for Ed25519-authenticated Rust endpoint agents).

### 2.3 Verification Results (F1)

- **Backend E2E (`Auth.e2e.test.ts`):** `13/13` PASSED (`86/86` total backend E2E).
- **Frontend Runtime (`frontend-runtime.test.tsx`):** `20/20` PASSED.
- **Live Headless Chromium `150.0.7871.181` CDP E2E (against `NODE_ENV=production` `dist/server.js`):**
  - `localStorage` contained ONLY `[veyonix_auth_event, veyonix_session_active]`, zero JWTs (`eyJ`), zero PII; `sessionStorage` empty; `document.cookie` excluded `veyonix_refresh`.
  - CDP `Network.getAllCookies` proved `veyonix_refresh` carried `httpOnly=true`, `sameSite=Strict`, `secure=true`, `path=/api/v1/auth`.
  - Hard F5 `Page.reload` rehydrated the dashboard session seamlessly via `POST /api/v1/auth/refresh`; deleting the cookie and reloading redirected fail-closed to `/`.
- **F1 Status:** **PASS / VERIFIED**

---

## 3. Workstream F2 — Agent Signing & Signed Update Lifecycle Audit

### 3.1 Verified Implemented Controls (`updater.rs`, `veyonix-release-signer`, `build-and-sign-msi.ps1`)

- **Manifest Authenticity (`updater.rs:1-66`):** Ed25519 signature over length-prefixed canonical `VEYONIX-UPDATE-MANIFEST-V1` domain payload verified against pinned `trustedKeys` map (`signing_key_id`), rejecting duplicate JSON keys, non-canonical payloads, expired manifests, channel/OS/arch mismatches, and revoked key IDs (`revokedKeyIds`).
- **Anti-Downgrade (`updater.rs:141-185`):** Strict SemVer 2.0.0 parser rejects path traversal (`/` `\` `..`), leading zeros, downgrades (`proposed <= current`), and unsupported base versions (`current < min_supported_version`).
- **Artifact Integrity & Atomic Rollback (`updater.rs:17-21,57-66`):** Enforces HTTPS-only URLs, exact SHA-256 verification before staging, symlink rejection, `rollback-state.json` journal persistence, and automatic binary rollback on activation failure.
- **Fail-Closed Packaging (`build-and-sign-msi.ps1:45-139`):** Mutually exclusive `-BuildUnsigned` (explicitly tagged `UNSIGNED_TEST_ARTIFACT`) vs `-RequireSigning` (enforcing Authenticode SHA-256 + RFC 3161 timestamping + `Get-AuthenticodeSignature == Valid`). Zero signing keys committed to repository.

### 3.2 Remaining Gaps Required for Production Signed Update Lifecycle

| Gap                                      | Current State                                                                                  | Required Remediation                                                                                                                                          |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Production Authenticode Certificate      | Not procured (`-BuildUnsigned` only in CI)                                                     | Acquire EV/OV code-signing cert (HSM/cloud KMS) and enforce `-RequireSigning` in release pipeline                                                             |
| Offline Ed25519 Root/Release Key Custody | Ephemeral test keys in CI (`veyonix-release-signer keygen-dev`)                                | Provision offline air-gapped/HSM Ed25519 signing key + key-rotation/revocation bundle baked into MSI                                                          |
| Live `UPDATE_AGENT` MSI Self-Update      | `PartiallySupported` in `dispatcher.rs:96-99` (returns `UNSUPPORTED_CAPABILITY` on standalone) | Wire `UPDATE_AGENT` -> verified manifest download -> Authenticode `WinVerifyTrust` check -> silent `msiexec /i` upgrade + health-check rollback on Windows VM |

---

## 4. Workstream F3 — Website Enforcement Limitations & Defensible Architecture

### 4.1 Honest Threat Analysis of Current `hosts`-File Enforcer (`enforcement-website/src/enforcer.rs`)

| Attack / Bypass Vector             | Current Veyonix Behavior                                                                                                                             | Risk                                      |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| **DNS-over-HTTPS (DoH)**           | Chrome, Edge, and Firefox with Secure DNS enabled bypass `C:\Windows\System32\drivers\etc\hosts` completely.                                         | **HIGH (Trivial Bypass)**                 |
| **IPv6 Dual-Stack Bypass**         | `enforcer.rs:109` writes ONLY `0.0.0.0 <domain>` — NO IPv6 `:: <domain>` entry. Dual-stack Windows endpoints can still resolve `AAAA` records.       | **HIGH (Concrete Code Gap)**              |
| **DNS Cache & Keep-Alive Sockets** | No `DnsFlushResolverCache()` call after hosts write; active HTTP/2 & QUIC sockets stay open until expiry.                                            | **MEDIUM**                                |
| **Alternate DNS / VPN / Proxy**    | Any SOCKS/HTTP proxy or split/full-tunnel VPN resolves hostnames remotely, bypassing local `hosts`.                                                  | **HIGH**                                  |
| **Local Administrator Bypass**     | A local admin can edit `hosts`, stop `VeyonixAgent`, or disable enforcement (mitigated only by non-admin standard user accounts + tamper telemetry). | **MEDIUM (By Design without Kernel PPL)** |

### 4.2 Defensible Phased Enforcement Architecture

Veyonix explicitly **does NOT claim full EDR or network quarantine capability** at MVP. Recommended phased upgrade path:

1. **Immediate Hardening (Low Risk, 0.5 day):** Write both `0.0.0.0 <domain>` AND `:: <domain>` in `enforcer.rs`, and invoke Win32 `DnsFlushResolverCache()` after hosts updates.
2. **Pilot-Grade Browser Control (2–4 days, Windows VM required):** Manage enterprise browser GPO/registry policies (`HKLM\SOFTWARE\Policies\Google\Chrome`, `Microsoft\Edge`, `Mozilla\Firefox`) to set `DnsOverHttpsMode = off` (or pin to managed DNS) and disable unauthorized proxy extensions on managed endpoints.
3. **Enterprise-Grade Network Filtering (1–2+ weeks, Kernel/WFP Engineering):** Implement a **Windows Filtering Platform (WFP)** user-mode ALE filter + optional signed callout driver (or local loopback DNS proxy enforced via WFP port-53/853/443-DoH-resolver IP blocks) with strict control-plane allowlisting (also unlocking safe `QUARANTINE_DEVICE`).

---

## 5. Pass/Fail Status & Limitations

- **F1 (Browser Token & CSRF):** **PASS / VERIFIED** (`e8c90ca`)
- **F2 (Signed Updater Lifecycle):** **DESIGN & VERIFIER VERIFIED; PRODUCTION SIGNING & WINDOWS MSI EXECUTION PENDING**
- **F3 (Website Enforcement Audit):** **AUDIT COMPLETE; HOST-LEVEL ENHANCEMENTS & WINDOWS VM TESTING PENDING**
- **Limitations:** Cross-origin production reverse-proxy TLS/CSP deployment (`P1-1`) and Windows VM verification (`P0-2`, `P1-3`, `P1-5`) remain outside local Linux host capabilities.
