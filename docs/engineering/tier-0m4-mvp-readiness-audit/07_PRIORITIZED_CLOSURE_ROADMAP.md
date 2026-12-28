# Tier 0M.4 — Prioritized Closure Roadmap

**Current Weighted MVP Completion:** `77.0%`  
**Current Classification:** `MVP PARTIALLY COMPLETE — CRITICAL BLOCKERS REMAIN`  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## Stage 1 — Immediate CI Closure (Closes `P0-1` & `P0-3`, Target: 1 Day Estimate)

1. **Owner-Authorized Push of `feat/hardening-and-roadmap` (`6934d1b`):**
   - Triggers hosted Veyonix CI across all 7 jobs (`9` matrix executions).
   - **Exit Gate:** 9/9 green jobs:
     - `Lint, Type Check & Format Check`
     - `Dependency Security Audit`
     - `Unit Tests` (`93/93` after shared builds)
     - `Integration & E2E (PG 17 + Redis 7)` (`23/23` + `85/85`)
     - `Integration & E2E (PG 18 + Redis 8)` (`23/23` + `85/85`)
     - `Build & Schema Validation` (`18/18` frontend runtime + ESM bundle + Prisma validate)
     - `Rust Agent (ubuntu-latest)`
     - `Rust Agent (windows-latest)` (MSI build + **live Windows COM inspection** + `veyonix-release-signer.exe` roundtrip + unsigned MSI artifact upload)
     - `Docker Production Image & Live SIGTERM Validation` (production + migrator builds, non-root hygiene, PG 17 + Redis 7 + API/Worker role isolation + `dumb-init` SIGTERM + Compose migration gating)
2. If any hosted-only issue surfaces in PG 17, Windows COM, or Docker, fix strictly that defect with regression coverage before moving to Stage 2.

---

## Stage 2 — Real Windows Endpoint MVP Qualification (Closes `P0-2`, Target: 1–2 Days Estimate)

1. Provision a clean Windows 10/11 x64 VM (non-domain + standard user account alongside Administrator).
2. Download the CI-generated `veyonix-agent-0.1.0-x64.msi` and run a scripted end-to-end qualification:
   - Silent MSI install (`msiexec /i ... /qn /l*v install.log`).
   - Confirm `VeyonixAgent` service running under `NT AUTHORITY\SYSTEM`, auto-start (`StartType = 2`), failure recovery active.
   - Confirm `%ProgramData%\Veyonix` ACLs match `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` and standard user cannot read DPAPI key material.
   - Enroll live against the control plane using a single-use enrollment token; confirm heartbeat, inventory, and WebSocket connection in the React dashboard.
   - Apply real policies from the UI: website block, app block (verify blocked app dies & `explorer.exe`/`veyonix-agent.exe` stay alive), Focus Mode window open/close (verify permanent website blocks survive Focus rollback).
   - Dispatch `REFRESH_POLICY`, `SYNC_TELEMETRY`, `COLLECT_DIAGNOSTICS`, `LOCK_DEVICE` (verify Session 0 `WTSDisconnectSession` locks interactive desktop), and `RESTART_AGENT`.
   - Reboot VM offline; verify boot-cached policy stays enforced and queued telemetry flushes upon reconnect.
   - Run upgrade and clean uninstall (`msiexec /x`), verifying `agent.toml` preservation on upgrade and zero orphaned processes/hosts blocks on uninstall.
3. **Milestone Unlocked:** **Credible End-to-End Windows `MVP DEMO READY`** (~`88%–90%` weighted MVP completion).

---

## Stage 3 — Limited Pilot Hardening (Closes `P1-1` through `P1-5`, Target: 1–1.5 Weeks Estimate)

1. **`P1-1`:** Add `apps/frontend/Dockerfile` + Nginx reverse-proxy/CSP config + Compose `frontend` profile.
2. **`P1-2`:** Move frontend access JWT out of `localStorage` into memory-only state backed by HttpOnly refresh cookie + same-origin proxy.
3. **`P1-4`:** Add headless Playwright browser E2E suite exercising auth, RBAC, devices, policies, and reports against live stack.
4. **`P1-5`:** Implement DoH mitigation (managed browser policy / registry enforcement) for Windows website filtering and verify on Chrome/Edge/Firefox.
5. **`P1-3`:** Obtain Authenticode code-signing cert + offline Ed25519 signing key, implement live `UPDATE_AGENT` MSI silent upgrade + rollback verification, and qualify `0.1.0 -> 0.1.1` on Windows VM.
6. **Milestone Unlocked:** **Controlled Limited Pilot Ready** (`>= 80%` pilot readiness).

---

## Stage 4 — Operational Polish & Production Readiness (Closes `P2-1`..`P2-3`, `P3-1`..`P3-2`, Target: 3–6 Weeks Estimate)

1. **`P2-1`–`P2-3`:** Consolidate operator runbooks into `docs/operations/`, run staged PG 17 backup/restore and Redis/API failover drills, clean legacy frontend template files & CI warnings, clear moderate advisories, and finalize `LICENSE`.
2. **`P3-1`–`P3-2`:** Implement WFP network quarantine (`QUARANTINE_DEVICE`) with management allowlist, remote signed config updates (`UPDATE_CONFIGURATION`), multi-node WebSocket scale/failover testing, production KMS/HSM governance, and independent third-party penetration test before any production release.
