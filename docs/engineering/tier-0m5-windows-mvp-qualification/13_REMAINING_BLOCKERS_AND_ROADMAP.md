# Tier 0M.5 — 13: Remaining Blockers (P0–P3) & Closure Roadmap

**Mission ID:** `VEYONIX-T0M.5`  
**Date:** `2026-12-28`  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Blockers Closed / Advanced in Tier 0M.5

| ID                                                                 | Previous Status (Tier 0M.4) | Tier 0M.5 Status                                                         | Evidence                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`P1-2`** _(Eliminate `localStorage` access-token persistence)_   | Open P1                     | **CLOSED (VERIFIED)**                                                    | Commit `e8c90ca`: memory-only access JWT, legacy storage purge, `HttpOnly; Secure; SameSite=Strict` refresh cookie + CSRF `403` guard, verified in `Auth.e2e.test.ts` (`13/13`), `frontend-runtime.test.tsx` (`20/20`), and live Chromium `150` CDP E2E (`10/10`). |
| **`P1-4`** _(Live browser E2E against running backend + frontend)_ | Open P1                     | **PARTIALLY CLOSED (LOCAL LIVE E2E VERIFIED; CI INTEGRATION REMAINING)** | Executed `10/10` real Headless Chromium `150.0.7871.181` CDP E2E scenarios against compiled `NODE_ENV=production` backend + PG `18.6` + Redis `8.0.6` + Vite `6.3.5`. Remaining sub-item: commit reproducible Playwright/CDP browser E2E into GitHub Actions CI.   |

---

## 2. Active Remaining Blockers

### P0 — Blocks Credible Full Windows Endpoint MVP Demonstration

1. **`P0-1` — First Green Hosted GitHub Actions Run (`d7a9223` + `6934d1b` + `e8c90ca` Unpublished)**
   - **Blocker:** `origin/feat/hardening-and-roadmap` remains at `204a9d1`; all 3 corrective commits (`d7a9223`, `6934d1b`, `e8c90ca`) await owner push authorization.
   - **Closure Gate:** Owner executes `git push origin feat/hardening-and-roadmap` and verifies **`9/9` green hosted jobs** (`0` skipped) on SHA `e8c90cad8361e109ef527db84b23e0c241ae88a7`, including uploaded `veyonix-agent-windows-x64-unsigned-msi`.
2. **`P0-2` — Zero Real Windows 10/11 Endpoint Runtime Validation**
   - **Blocker:** No Windows VM exists on this Linux host; MSI installation, `NT AUTHORITY\SYSTEM` DPAPI `VDP2` + NTFS DACL enforcement, SCM crash/reboot recovery, live `veyonix-agent.exe` enrollment/telemetry, real website/app/Focus enforcement, and Session 0 `WTSDisconnectSession` (`LOCK_DEVICE`) remain unexecuted on Windows.
   - **Closure Gate:** Execute the exact Windows 11 VM qualification scripts documented in Reports `03`–`07` against the CI-built MSI and record logs, Event Viewer exports, and screenshots.
3. **`P0-3` — Zero Docker Container Build & Live Runtime Execution**
   - **Blocker:** Docker daemon unavailable locally (`NOT RUN`); hosted `docker` job skipped in Run #12.
   - **Closure Gate:** Pass hosted CI `docker` job (or run on a Docker host) verifying `production` & `migrator` builds, UID `1001`, zero devDeps, PG 17 + Redis 7 role isolation, Compose migration-failure gating, and `dumb-init` `SIGTERM` exit `0`.

### P1 — Required Before Any Limited External Pilot

4. **`P1-1` — Frontend Production Packaging (Dockerfile / Nginx Reverse Proxy / CSP)**
   - Add `apps/frontend/Dockerfile`, Nginx SPA + `/api` + `/ws` reverse proxy with strict CSP/HSTS headers, and a `frontend` service in `docker-compose.yml` (same-origin serving also guarantees seamless `SameSite=Strict` refresh cookie delivery in production).
5. **`P1-3` — Production Authenticode + Offline Ed25519 Signing & Live `UPDATE_AGENT` MSI Upgrade**
   - Procure Authenticode signing cert (`-RequireSigning`), establish offline Ed25519 key custody + key rotation/revocation policy, wire live `UPDATE_AGENT` `msiexec` execution with `WinVerifyTrust` + atomic rollback, and qualify a `0.1.0 -> 0.1.1` upgrade + forced-failure rollback on Windows VM.
6. **`P1-4b` — Integrate Browser E2E Suite into Automated CI**
   - Convert the verified Tier 0M.5 10-scenario live Chromium E2E flow into a committed CI job (Playwright or zero-dep CDP runner) covering `/register`, `/verify-email`, `/student`, and multi-role RBAC denials in addition to admin flows.
7. **`P1-5` — Website Filtering Hardening (IPv6 `::`, DNS Cache Flush & Browser DoH Mitigation)**
   - Immediately add IPv6 `:: <domain>` + `DnsFlushResolverCache()` in `enforcement-website/src/enforcer.rs`, and implement managed browser DoH policies and/or WFP DNS/SNI filtering before promising DoH-resistant website blocking to education/enterprise pilots.

### P2 — Operational & Product Hygiene

8. **`P2-1` — Promote Curated Operator Runbooks (`docs/operations/`) & Staging TLS/SMTP/PG 17 Backup Drills**
9. **`P2-2` — UI & Workspace Polish:** Fix `Policies.tsx` notice-clear race (`handleAssign` -> `handleSelectPolicy` wiping `setNotice('')`), clean legacy Figma/template artifacts in `apps/frontend/src`, align `clean` script `tsbuildinfo`, and align `unit-tests` coverage artifact upload.
10. **`P2-3` — Resolve Remaining 3 Moderate Production Dependency Advisories & Establish Root `LICENSE` Provenance**

### P3 — Post-MVP Enterprise Expansion

11. **`P3-1` — WFP Network Quarantine (`QUARANTINE_DEVICE`) with Control-Plane Allowlist & Anti-Lockout Safety**
12. **`P3-2` — Remote Signed Config (`UPDATE_CONFIGURATION`), mTLS/Cert Rotation (`REFRESH_CERTIFICATE`), Multi-Node HA WebSocket Benchmark & External Penetration Test**

---

## 3. Recommended Execution Sequence

1. **Immediate (Owner Action — ~15 min):** Push `e8c90cad8361e109ef527db84b23e0c241ae88a7` (`git push origin feat/hardening-and-roadmap`) -> closes **`P0-1`** and **`P0-3`**, and produces the inspectable `veyonix-agent-0.1.0-x64.msi` artifact.
2. **Next Sprint (Windows 11 VM — 1–2 days):** Execute Reports `03`–`07` procedures on a disposable Windows 11 VM, fix any Win32/SCM/hosts-IPv6 issues discovered -> closes **`P0-2`**.
3. **Pilot Readiness Sprint (3–5 days):** Implement `P1-1` (frontend Dockerfile/Nginx/CSP), `P1-4b` (CI browser E2E), `P1-5` (IPv6 + DNS flush + managed browser DoH), and `P1-3` (Authenticode + offline Ed25519 + live `UPDATE_AGENT`).
