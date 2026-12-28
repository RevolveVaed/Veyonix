# Tier 0M.4 — Critical Remaining Blockers (P0–P3)

**Note on Effort Estimates:** All engineering effort figures below are **estimates** based on codebase complexity and assume access to the required target environments (GitHub Actions, Windows 10/11 VM, Docker host, signing certificates).

---

## P0 — Prevents Credible Full MVP Demonstration or Creates Serious Security/Reliability Risk

### `P0-1` — Zero Green Hosted GitHub Actions Run (`d7a9223` + `6934d1b` Unpublished)

- **Description:** Run #12 (`204a9d1`) failed in 4 jobs and skipped 2 jobs. Local fixes `d7a9223` (shared workspace builds) and `6934d1b` (Windows MSI COM SQL/cleanup) have not been pushed or executed on GitHub Actions.
- **Evidence:** `02_RUN12_LOG_RECONCILIATION.md` (`Unit Tests`, `PG 17+Redis 7`, `PG 18+Redis 8`, `Rust Agent (windows-latest)` failed; `Build` and `Docker` skipped).
- **Impact:** No hosted verification of PG 17+Redis 7 E2E, Windows COM MSI inspection + signer roundtrip, or Docker production/migrator image builds. Also leaves raw Run #12 integration stdout uncertainty unclosed.
- **Required Acceptance Test:** Owner-authorized push of `6934d1b` producing 9/9 green jobs in GitHub Actions (including uploaded `veyonix-agent-windows-x64-unsigned-msi` artifact).
- **Dependencies:** Owner push authorization.
- **Estimated Engineering Effort (Estimate):** `0.5–1 hour` (assuming no unexpected hosted-only regressions; `2–4 hours` if a secondary hosted issue appears).

### `P0-2` — Zero Real Windows Endpoint Runtime Validation (Install, DPAPI, Enforcement, C2)

- **Description:** Neither the WiX v4 MSI installer, `VeyonixAgent` `LocalSystem` Windows Service, DPAPI `VDP2` + NTFS DACL enforcement, Ed25519 live agent enrollment, website/app/Focus enforcement, nor Session 0 `WTSDisconnectSession` (`LOCK_DEVICE`) has ever executed on a real Windows 10/11 endpoint.
- **Evidence:** `04_PRODUCT_ACCEPTANCE_MATRIX.md` Areas B, C, D; Linux-only local host (`01_REPOSITORY_BASELINE.md`).
- **Impact:** Core endpoint value proposition is unproven on the target OS; real-world Win32 edge cases (SCM startup timing, NTFS ACLs, Defender SmartScreen, process termination permissions, Session 0 lock) could break an MVP demo immediately.
- **Required Acceptance Test:** Scripted Windows 10/11 VM qualification protocol covering: MSI install -> `VeyonixAgent` running as `SYSTEM` -> DPAPI/DACL check -> live Ed25519 enrollment -> policy apply (website block, app kill, Focus Mode on/off) -> `LOCK_DEVICE` & `REFRESH_POLICY` -> reboot persistence -> upgrade & clean uninstall.
- **Dependencies:** `P0-1` (built MSI artifact) + Windows 10/11 test VM.
- **Estimated Engineering Effort (Estimate):** `1–2 days` (including fixing any real-Windows Win32 defects discovered).

### `P0-3` — Zero Docker Container Build & Live Container Runtime Verification

- **Description:** `apps/backend/Dockerfile` (`production` and `migrator` stages), `docker-compose.yml` migration gating (`condition: service_completed_successfully`), `docker-compose.tools.yml` fail-closed checks, and `dumb-init` SIGTERM exit `0` have never run inside an actual Docker daemon.
- **Evidence:** Local `docker` binary unavailable (`01_REPOSITORY_BASELINE.md`); hosted `docker` job skipped in Run #12 (`02_RUN12_LOG_RECONCILIATION.md`).
- **Impact:** Containerized deployment could fail on first real deploy due to pnpm symlink geometry, Alpine native module (`argon2`) linking, or Prisma 7 ESM resolution inside stage 5.
- **Required Acceptance Test:** Green hosted GitHub Actions `docker` job (or Docker host run) passing all image-hygiene, non-root UID 1001, migrator idempotency, API/worker role isolation, Compose failure-gating, and `dumb-init` SIGTERM assertions.
- **Dependencies:** `P0-1`.
- **Estimated Engineering Effort (Estimate):** `0.5 day` (more if Alpine/pnpm container fixes are required).

---

## P1 — Required for a Dependable Limited External Pilot

### `P1-1` — Frontend Production Packaging (Dockerfile / Reverse Proxy / CSP / Security Headers)

- **Description:** `apps/frontend` has no `Dockerfile`, Nginx/Caddy static-serving configuration, CSP headers, or Compose service.
- **Evidence:** `ls apps/frontend/Dockerfile` (`No such file`); `docker-compose.yml` defines only `postgres`, `redis`, `mailpit`, `migrate`, `api`, `worker`.
- **Impact:** Operators cannot deploy the full web console + API reproducibly via Compose/containers without hand-crafting a reverse proxy.
- **Required Acceptance Test:** Multi-stage frontend Dockerfile + Nginx proxy config serving SPA routes (`/login`, `/dashboard`, etc.), proxying `/api/` and `/ws/`, enforcing strict CSP, and verified in CI.
- **Dependencies:** `P0-3`.
- **Estimated Engineering Effort (Estimate):** `0.5–1 day`.

### `P1-2` — Eliminate Browser `localStorage` Access-Token Persistence (XSS Hardening)

- **Description:** `apps/frontend/src/core/api/client.ts:34,47-65` persists `veyonix_access_token` in browser `localStorage` (while refresh token is already HttpOnly cookie).
- **Evidence:** Direct inspection of `apps/frontend/src/core/api/client.ts` + `AuthContext.tsx`.
- **Impact:** Any future XSS vulnerability or malicious browser extension can exfiltrate active bearer access tokens directly from `localStorage`.
- **Required Acceptance Test:** Store access JWT strictly in JS module memory (rehydrating on page reload via single-flight `POST /api/v1/auth/refresh` HttpOnly cookie) + automated unit/browser tests proving zero tokens in `localStorage`/`sessionStorage`.
- **Dependencies:** `P1-1` (same-origin reverse proxy ensures reliable HttpOnly cookie delivery).
- **Estimated Engineering Effort (Estimate):** `0.5–1 day`.

### `P1-3` — Production Authenticode & Offline Ed25519 Signing Pipeline + Live `UPDATE_AGENT` MSI Execution

- **Description:** CI intentionally produces `UNSIGNED_TEST_ARTIFACT` MSIs with ephemeral keys, and `UPDATE_AGENT` automated MSI install (`msiexec` silent upgrade + rollback verification) is still marked `PartiallySupported` in `dispatcher.rs:97`.
- **Evidence:** `apps/agent/installer/windows/build-and-sign-msi.ps1`, `apps/agent/crates/commands/src/dispatcher.rs:96-99`.
- **Impact:** Pilot Windows devices will trigger Windows SmartScreen warnings and cannot receive safe unattended agent updates.
- **Required Acceptance Test:** Code-signing certificate (`-RequireSigning`) + offline Ed25519 production key signing + real Windows VM `0.1.0 -> 0.1.1` signed upgrade and forced-failure rollback drill.
- **Dependencies:** `P0-2` + EV/OV Authenticode code-signing certificate & offline signing HSM/key custody.
- **Estimated Engineering Effort (Estimate):** `2–3 days` (excluding external certificate procurement lead time).

### `P1-4` — Live Browser End-to-End Test Suite (Playwright) Against Running Backend + Frontend

- **Description:** Frontend testing currently covers 18 SSR/module runtime checks (`frontend-runtime.test.tsx`) without exercising real browser navigation, cookies, WebSocket updates, or real backend HTTP calls.
- **Evidence:** `apps/frontend/tests/frontend-runtime.test.tsx` is the only frontend test file.
- **Impact:** UI/API contract drift, CORS/cookie bugs, or modal/form regressions can escape undetected.
- **Required Acceptance Test:** Headless Chromium Playwright suite exercising login, org dashboard, device list, policy creation/preview, user invitation, reports, and role-based UI denials against live API + PostgreSQL + Redis.
- **Dependencies:** `P1-1`.
- **Estimated Engineering Effort (Estimate):** `1–2 days`.

### `P1-5` — Browser DNS-over-HTTPS (DoH) Mitigation for Website Filtering

- **Description:** `WebsiteFilterEnforcer` enforces domain blocks via the OS `hosts` file (`0.0.0.0`), which modern Chrome/Edge/Firefox browsers bypass by default when DoH is enabled.
- **Evidence:** `apps/agent/crates/enforcement-website/src/enforcer.rs`.
- **Impact:** Pilot users in education/enterprise environments can trivially bypass website restrictions unless DoH is controlled or WFP DNS/SNI filtering is added.
- **Required Acceptance Test:** On a Windows VM, verify Chrome/Edge/Firefox fail to resolve blocked domains (via managed enterprise browser DoH policy or WFP DNS interception) with clean rollback when policy is removed.
- **Dependencies:** `P0-2`.
- **Estimated Engineering Effort (Estimate):** `2–4 days` (managed browser policy + registry) or `1–2 weeks` (WFP callout/filter).

---

## P2 — Important Product Completeness & Operational Improvements

### `P2-1` — Operator-Facing Runbook Consolidation & Staging TLS/SMTP/Observability Drills

- **Description:** 11 runbooks currently reside inside `docs/engineering/tier-0k-adversarial-hardening/runbooks/`; staging TLS termination, real SMTP/Resend mail delivery, Prometheus alert rules, and backup/restore drills on PostgreSQL 17 remain unexecuted in a staging environment.
- **Evidence:** `01_REPOSITORY_BASELINE.md`, `04_PRODUCT_ACCEPTANCE_MATRIX.md` Area G.
- **Impact:** Higher MTTR during pilot incidents and harder operator onboarding.
- **Required Acceptance Test:** Promote curated runbooks to `docs/operations/`, run staged PostgreSQL 17 backup/restore drill, and verify alert firing on API/Worker/Redis outage.
- **Dependencies:** `P0-3`, `P1-1`.
- **Estimated Engineering Effort (Estimate):** `1–2 days`.

### `P2-2` — Clean Up Legacy Frontend Template Artifacts, `clean` Script `tsbuildinfo`, & CI Action Warnings

- **Description:** Remove unused Figma/template files in `apps/frontend/src` (`Attributions.md`, `backend-setup.md`, `components/figma/ImageWithFallback.tsx`), update `packages/shared-*/package.json` `"clean"` to also remove `tsconfig.tsbuildinfo`, upgrade GitHub Actions from Node 20-deprecated `@v4` actions when Node 24-native versions stabilize, and align `unit-tests` coverage upload (`test:coverage` or remove empty upload).
- **Evidence:** `02_RUN12_LOG_RECONCILIATION.md`, `04_PRODUCT_ACCEPTANCE_MATRIX.md` Area F, Tier 0M.2 analysis.
- **Impact:** Reduces developer friction, noisy CI warnings, and repository clutter.
- **Required Acceptance Test:** Clean `pnpm clean && pnpm build`, zero Node 20 deprecation warnings, zero empty-artifact upload warnings.
- **Dependencies:** None.
- **Estimated Engineering Effort (Estimate):** `0.5 day`.

### `P2-3` — Resolve Remaining 3 Moderate Production Dependency Advisories & Verify `LICENSE` Provenance

- **Description:** `pnpm audit --prod` reports 3 moderate advisories (0 critical/high); root `LICENSE` provenance remains intentionally deferred per owner decision.
- **Evidence:** `03_TASK6313_VERIFICATION.md`; prior owner instruction preserving `LICENSE`.
- **Impact:** Enterprise procurement/compliance reviews flag moderate advisories and ambiguous licensing.
- **Required Acceptance Test:** `pnpm audit --prod --audit-level=moderate` clean (or formally risk-accepted) + owner-approved `LICENSE`.
- **Dependencies:** Upstream dependency releases & owner legal decision.
- **Estimated Engineering Effort (Estimate):** `0.5–1 day`.

---

## P3 — Post-MVP Enhancements

### `P3-1` — Windows Filtering Platform (WFP) Network Quarantine (`QUARANTINE_DEVICE`)

- **Description:** Currently fail-closed (`UnsafeToEnable`) until WFP allowlist rules (control-plane IP/DNS exemptions + anti-lockout recovery) are implemented and Windows VM-qualified.
- **Evidence:** `apps/agent/crates/commands/src/dispatcher.rs:91-94`.
- **Impact:** Adds EDR-grade host containment without risking permanent management lockout.
- **Required Acceptance Test:** Windows VM quarantine drill proving non-management traffic drops while control-plane C2 remains reachable to lift quarantine.
- **Dependencies:** `P0-2`.
- **Estimated Engineering Effort (Estimate):** `1–2 weeks`.

### `P3-2` — Remote Signed Config Replacement (`UPDATE_CONFIGURATION`), mTLS/Cert Rotation (`REFRESH_CERTIFICATE`), & Multi-Node HA Load/Failover Qualification

- **Description:** Currently explicitly `Unsupported` in `dispatcher.rs:100-109`; multi-node WebSocket horizontal scaling + external penetration test required before large-scale (1,000–10,000 endpoint) enterprise rollout.
- **Evidence:** `apps/agent/crates/commands/src/dispatcher.rs:100-109`.
- **Impact:** Required for enterprise fleet operations at target scale.
- **Required Acceptance Test:** Signed remote config test, 2+ API replicas WebSocket pub/sub failover benchmark, and third-party penetration test sign-off.
- **Dependencies:** `P1-3`, `P2-1`.
- **Estimated Engineering Effort (Estimate):** `2–4 weeks`.
