# PHASE 2A — 27: Security Regression Report

**Verification Scope:** Confirm every Phase 1 security guarantee remains intact under Fastify `5.12.8` plus verify all newly remediated Phase 2A security findings.

---

## 1. Phase 1 Mandatory Security Guarantees — Post-Migration Verification (`VERIFIED`)

|  #  | Security Guarantee                                                                                                                                                                    | Verification Evidence on Fastify 5.12.8                                                                                                                                                    |    Status    |
| :-: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------: |
|  1  | **Cross-tenant isolation** (Org A cannot read or modify Org B's orgs, devices, policies, or telemetry)                                                                                | `Phase1Security.e2e.test.ts` group 1 (3/3 passed) + `T-12` (Org B blocked `404` on Org A device activity) + `T-16` (20 concurrent Org A/B reads) + `T-18` (20 concurrent Device A/B reads) | **VERIFIED** |
|  2  | **RBAC & privilege escalation prevention** (ordinary users cannot grant themselves admin roles or exceed priority ceiling)                                                            | `Phase1Security.e2e.test.ts` group 2 (2/2 passed)                                                                                                                                          | **VERIFIED** |
|  3  | **Organization registration boundary** (users cannot register into arbitrary organizations without valid invitation)                                                                  | `Phase1Security.e2e.test.ts` group 3 (2/2 passed)                                                                                                                                          | **VERIFIED** |
|  4  | **Protected policies, metrics, and system routes** (unauthenticated and non-`SUPER_ADMIN` callers rejected)                                                                           | `Phase1Security.e2e.test.ts` group 4 (2/2 passed) + `T-21` (`X-Metrics-Token` valid `200`, invalid `401`, anon `401`) + `T-22` (real TCP `/metrics` `401`/`200`)                           | **VERIFIED** |
|  5  | **Device secret redaction & device revocation** (secrets never returned in API responses; revoked devices rejected immediately)                                                       | `Phase1Security.e2e.test.ts` group 5 (3/3 passed)                                                                                                                                          | **VERIFIED** |
|  6  | **Session lifecycle, refresh rotation & account lockout** (expired/revoked/reused tokens rejected, family compromised revocation, lockout `423`, password reset revokes all sessions) | `Auth.e2e.test.ts` (10/10 passed) + `Phase1Security.e2e.test.ts` group 6 (3/3 passed) + `T-07`/`T-08`/`T-23b`                                                                              | **VERIFIED** |
|  7  | **Clean HTTP 4xx error mapping & non-leakage** (auth/domain/Zod/Prisma errors return stable 4xx without leaking internals or stack traces)                                            | `Phase1Security.e2e.test.ts` group 7 (1/1 passed) + `T-09`/`T-10`/`T-11`/`T-21` + `Phase2APlatformHardening.test.ts` (`P2002`/`P2025`/`P2003` unit tests)                                  | **VERIFIED** |
|  8  | **Redis fail-closed enforcement** (Redis outage returns `503` on auth, session, permission, AND `@fastify/rate-limit@10` store paths — never silently bypassing security)             | `Phase1Security.e2e.test.ts` group 8 (2/2 passed) + **`T-15` (NEW: rate-limit Redis failure → `503`)** + **`T-20` (NEW: 10 concurrent Redis-outage requests → 10/10 `503`)**               | **VERIFIED** |
|  9  | **Atomic single-use enrollment token consumption** (concurrent enrollments cannot double-spend a `maxUses: 1` token)                                                                  | **`T-23` (NEW: 5 concurrent enrolls → exactly 1× `201`, 4× `4xx`)**                                                                                                                        | **VERIFIED** |

---

## 2. Security Improvements Introduced by Phase 2A (`VERIFIED`)

1. **Eliminated ALL Fastify-ecosystem production CVEs (`0` remaining across Fastify core + all 8 plugins + transitives):**
   - Removed unused `@fastify/jwt@8.0.1` (`fast-jwt@4.0.5` — **3 CRITICAL + 1 HIGH + 2 MODERATE** advisories eliminated).
   - Upgraded `fastify@4.29.1` → `5.12.8` (patches HIGH `1112877` Content-Type tab bypass, MOD `1115367` `X-Forwarded-*` spoofing, LOW `1112876`, HIGH `find-my-way` `1124273`).
   - Upgraded `@fastify/swagger-ui@4.2.0` → `6.1.5` (`@fastify/static@10.1.12` — patches HIGH `1124286` path-traversal guard bypass, MOD `1124285`, and legacy `cross-spawn`/`glob` chain).
   - Patched transitive `ws` (`8.23.2`, HIGH `1251030`), `@fastify/busboy` (`3.2.7`, HIGH `1240981`/`1240982`), and `fast-uri` (`3.1.9`, 7 HIGH advisories).
2. **Hardened `trustProxy` for Fastify 5.12.8:** Replaced numeric hop count `1` (which Fastify 5.12.8 rejects to block peer-spoofing) with private/loopback subnet trust (`'loopback, linklocal, uniquelocal'`) in production and `false` in dev/test (`resolveTrustProxy()`).
3. **Fixed Disallowed CORS Origin `500` Bug (`API-04`):** Replaced `callback(new Error(...), false)` with `callback(null, false)` per Authoritative Decision 3.6 (`T-06`).
4. **Hardened Encapsulated Error Handling (`ENC-01`):** Moved `app.setErrorHandler(errorHandler)` before `registerContainer`, `registerPlugins`, and `registerRoutes`.
5. **Closed Pino Redaction & Raw `console.error` Gaps (`OBS-02`):** Added `req.headers["x-api-key"]`, `body.newPassword`, `body.currentPassword`, `*.password`, `*.newPassword`, `*.currentPassword`; removed raw `console.error` from `src/server.ts`.
6. **Hardened Staging/Production `500` Detail Suppression:** `error-handler.ts` now suppresses `error.message` and `stack` on unexpected `500` responses in both `production` and `staging`.
