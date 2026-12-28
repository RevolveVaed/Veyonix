# Tier 0M.5 — 05: Endpoint Enrollment & Telemetry Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `B (Section 3.5)`  
**Date:** `2026-12-28`  
**Status:** **`PARTIALLY VERIFIED`** _(Control-plane Ed25519 enrollment, heartbeat, partitioned telemetry, RLS isolation, and live dashboard visibility VERIFIED; compiled Windows `.exe` live run BLOCKED)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Control Plane:** Compiled ESM `apps/backend/dist/server.js` (`NODE_ENV=production`, `PROCESS_ROLE=api`, `RLS_ENFORCE_RUNTIME_ROLE=true`, `DATABASE_RUNTIME_URL` ONLY — `DATABASE_URL` unset)
- **Database:** Ephemeral `PostgreSQL 18.6` (`13` Prisma migrations, `DEF-004=0`)
- **Cache/Rate-Limiting:** Hardened `Redis 8.0.6` (`infra/docker/redis/redis.conf`, `noeviction`, auth required)
- **Frontend & Browser:** Live Vite `6.3.5` + Headless `Chrome/150.0.7871.181`
- **Windows Endpoint VM:** **UNAVAILABLE** (`BLOCKED`)

---

## 2. Test Objective

Verify the complete endpoint lifecycle:

1. Single-use enrollment token provisioning from the admin console.
2. Ed25519 device keypair creation & enrollment (`POST /api/v1/agent/enroll`).
3. Ed25519 challenge-response authentication (`POST /api/v1/agent/auth/challenge`, `/verify`) + replay/tamper rejection.
4. Organization association and strict tenant isolation (RLS).
5. Heartbeat submission (`POST /api/v1/agent/heartbeat`) and health classification (`healthy`/`degraded`/`offline`).
6. Idempotent partitioned telemetry ingestion (`POST /api/v1/agent/telemetry/batch`).
7. Live visibility in `/devices`, `/agents`, `/agents/:id`, `/dashboard`, and `/reports`.
8. Real compiled Windows `.exe` offline/reconnect soak behavior.

---

## 3. Exact Commands / Procedures Executed

1. **Automated Backend Integration & E2E (`PostgreSQL 18.6` + `Redis 8.0.6`):**
   - `NODE_ENV=test pnpm --filter=@veyonix/backend test:integration` (`23/23` passed, including `PostgresRlsIsolation.test.ts` `12/12`)
   - `NODE_ENV=test pnpm --filter=@veyonix/backend test:e2e` (`86/86` passed, including `AgentV1Ed25519AndRealtime.e2e.test.ts` `5/5`)
2. **Live Full-Stack Chromium CDP + Real Ed25519 HTTP Protocol Test:**
   - Logged into `http://localhost:5179` (`Chrome/150.0.7871.181`) as seeded `admin@veyonix.com` (`veyonix-hq`, `ENTERPRISE`).
   - Clicked `Generate Enrollment Token` on `/devices` to obtain a live single-use token from `POST /api/v1/organizations/:orgId/devices/tokens`.
   - Generated an ephemeral Ed25519 keypair, enrolled `WIN11-E2E-TEST-01` (`windows 11.24H2 x86_64`, `agentVersion: 0.1.0`), completed Ed25519 challenge-verify auth, posted live heartbeat (`uptimeSecs: 315`), and posted a telemetry batch (`hostMetrics` + `WEBSITE_BLOCK` event for `distraction.example`).
   - Verified `WIN11-E2E-TEST-01` rendered live in `/devices` (`healthy`), `/agents`, `/agents/:id`, and telemetry rendered in `/reports`.

---

## 4. Expected vs Actual Result

| Stage                                                                          | Expected                                                                        | Actual                                                                                                      | Status      |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ----------- |
| Enrollment token generation (UI -> API -> PG)                                  | Single-use token displayed once; SHA-256 stored                                 | Live token generated & consumed once                                                                        | **PASS**    |
| Ed25519 device enrollment + challenge-verify                                   | `201` enroll (no legacy `deviceSecret`), `200` verify, replay blocked `401`     | Device `01a2baaa-65c9-761c-ae0d-18299b71a50c` enrolled & verified; `AgentV1Ed25519AndRealtime` `5/5` passed | **PASS**    |
| Tenant isolation (RLS + cross-org IDOR)                                        | Cross-tenant device read/revoke/telemetry blocked                               | `PostgresRlsIsolation` `12/12` + `Phase1Security` `21/21` passed                                            | **PASS**    |
| Heartbeat & partitioned telemetry ingestion                                    | `200` heartbeat + `200` deduplicated telemetry batch                            | `WIN11-E2E-TEST-01` marked `healthy`; `distraction.example` rendered live in `/reports`                     | **PASS**    |
| Compiled `veyonix-agent.exe` live enrollment & offline/reconnect on Windows VM | Native Windows service enrolls, buffers offline telemetry in `sled`, reconnects | Not executed (no Windows VM)                                                                                | **BLOCKED** |

- **Overall Report Status:** **`PARTIALLY VERIFIED`**

---

## 5. Exact Windows 11 VM Completion Procedure (Remaining Gap)

Once `veyonix-agent-0.1.0-x64.msi` is installed on a Windows 11 VM with network reachability to the Veyonix API:

1. Generate a single-use enrollment token in `/devices`.
2. Edit `C:\ProgramData\Veyonix\agent.toml` with `server_url = "https://<backend-host>"` and run:
   ```powershell
   Stop-Service VeyonixAgent
   & "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" enroll --config "C:\ProgramData\Veyonix\agent.toml" --token "<SINGLE_USE_TOKEN>"
   Start-Service VeyonixAgent
   ```
3. Confirm device appears `healthy` in `/devices`, disconnect VM NIC for 16 minutes to verify `offline` classification + local `sled` buffering, reconnect NIC, and confirm recovery to `healthy` and buffered telemetry flush.

---

## 6. Relevant Hashes & Limitations

- Compiled Backend `apps/backend/dist/server.js` SHA-256: `56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457`
- **Limitations:** Control-plane enrollment/telemetry was exercised via real Ed25519 HTTP calls in both Vitest E2E and the live Chromium test harness, NOT from the compiled Windows `veyonix-agent.exe` running under `LocalSystem`.
