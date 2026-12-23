# 13 — Controlled Pilot Acceptance Plan (`5–10` Managed Test Devices)

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Target Pilot Scope:** **5–10 institution-owned Windows 10/11 test/lab devices** operated strictly by engineering/IT staff (e.g., Scaler IT Lab staging pilot) — **ZERO student BYOD laptops, ZERO real student personal data**.  
**Duration:** 14 calendar days (minimum 7 consecutive days incident-free before exit evaluation).

---

## 1. Mandatory Entry Criteria (MUST ALL BE `PASS` Before Enrolling Device #1)

Pilot enrollment is **HARD-BLOCKED** until every external and pre-pilot gate below turns green:

| Entry Gate                                                                                                                                                                                                                              | Current Status | Concrete Closure Proof Required                                                                                                                                                                |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **E-01:** Commit approval + Push + Green 7-job GitHub Actions CI (incl. `windows-latest` MSVC + `docker` `production` & `migrator` on `postgres:17-alpine` & `redis:7-alpine`)                                                          | **`BLOCKED`**  | Archived GitHub Actions run URL with 7/7 jobs green on target commit SHA.                                                                                                                      |
| **E-02:** Staging Docker / Managed PG 17 + Redis 7 deployment with real TLS 1.3 cert, `TRUST_PROXY` CIDR pinned, zero `DATABASE_URL` in API/worker, and verified off-host WAL backup + restore drill                                    | **`BLOCKED`**  | Staging `/health/ready === 200`, `docker exec` env verification, staging DR restore log.                                                                                                       |
| **E-03:** Real External Email Sandbox (SPF/DKIM/DMARC verified TLS SMTP or Resend)                                                                                                                                                      | **`BLOCKED`**  | Verified staging admin email arrival, single-use link consumption, `deliveryStatus = 'SENT'`.                                                                                                  |
| **E-04:** Native Windows 10/11 VM Qualification (`W-01` through `W-08` from [Report 04](file:///home/vaed/Desktop/Veyonix/Veyonix-/docs/engineering/tier-0e-production-qualification/04_WINDOWS_NATIVE_AGENT_RUNTIME_QUALIFICATION.md)) | **`BLOCKED`**  | Verified `LocalSystem` SCM start/stop/reboot, DPAPI `VDP2` + NTFS ACL non-admin denial, Session 0 `LOCK_DEVICE`, `hosts` + Defender coexistence, offline reconnect flush, and clean uninstall. |
| **E-05:** Hide or feature-gate the 6 mocked frontend pages (`T0E-FE-002`) OR wire `Policies.tsx` + enrollment token UI before giving IT admins browser access                                                                           | **OPEN**       | Zero misleading hardcoded demo data (`LAPTOP-WIN-4872`, `gaming.example.com`) visible to pilot operators.                                                                                      |
| **E-06:** 15-minute staging sustained telemetry soak + multi-device WebSocket reconnect test                                                                                                                                            | **`NOT RUN`**  | Flat RSS, zero dropped events, P99 `< 100 ms`.                                                                                                                                                 |
| **E-07:** Written Pilot Governance Sign-Off (institution-owned lab hardware only, pilot exit wipe date, IT support contact)                                                                                                             | **PENDING**    | Signed 1-page pilot charter from institutional IT sponsor.                                                                                                                                     |

---

## 2. Controlled Pilot Scope & Guardrails

- **In Scope:**
  - `1` Education-edition organization (`ProductEdition.EDUCATION`), `1` Site (e.g., `Bengaluru-Lab-Pilot`), `1` DeviceGroup (`Pilot-Win11-Lab`), `1–2` `ORG_ADMIN` operators.
  - `5–10` freshly imaged or IT-owned Windows 10/11 laptops enrolled via single-use SHA-256 enrollment tokens + Ed25519 keys.
  - Enabled features: Heartbeat health monitoring (`5m`/`15m`), CPU/RAM host telemetry, WebSocket `/ws/v1/agent` connectivity, `PING` / `GET_AGENT_STATUS` / `REFRESH_POLICY` / `SYNC_TELEMETRY` / `LOCK_DEVICE` commands, controlled non-disruptive test website policy (`example.org` test domain), and device revocation drill.
- **Explicitly Out of Scope for Pilot:**
  - Personal student BYOD laptops or real student PII/accounts.
  - Aggressive process-killing policies on critical instructional software without dry-run allowlisting.
  - Multi-campus delegation (`SITE_ADMIN` / `GROUP_ADMIN` deferred to post-pilot sprint).
  - Automatic agent upgrades (`UPDATE_AGENT` unimplemented — updates during pilot are manual IT rollout).

---

## 3. Pilot Abort / Rollback Triggers (Immediate Halt Criteria)

Halt the pilot immediately and execute clean agent uninstall on affected test devices if ANY of the following occurs:

1. Windows BSOD, service crash loop (`> 3` restarts/hour), CPU `> 10%` sustained, or agent RAM `> 150 MB` on any pilot laptop.
2. Windows Defender / Endpoint AV false-positive quarantine or corruption of `%SystemRoot%\System32\drivers\etc\hosts`.
3. Any cross-tenant data visibility, authentication bypass, or secret exposure in logs.
4. Control plane `/health/ready` outage `> 15 minutes` or unrecoverable telemetry data loss.

---

## 4. Measurable Pilot Exit Criteria (Required to Approve Phase 2 Institutional Expansion)

| Metric                                                          | Target Threshold                                                                                                    |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Agent Service Uptime across `5–10` Windows laptops over 14 days | **≥ 99.5%** (survives sleep/wake, Wi-Fi roam, and ≥ 5 reboots per device)                                           |
| Heartbeat Accuracy (`Dashboard.tsx` & `Devices.tsx`)            | **100%** accurate `healthy`/`degraded`/`offline` transitions within `5m`/`15m` windows                              |
| Telemetry Delivery & Offline Catch-Up                           | **0%** lost events across forced 30-min offline tests; **0** duplicate DB rows                                      |
| Command Execution (`PING`, `REFRESH_POLICY`, `LOCK_DEVICE`)     | **≥ 99%** completion within `10s` online (and within `60s` after offline reconnect)                                 |
| Revocation Latency                                              | **100%** revoked test devices disconnected from `/ws/v1/agent` within `5s` and rejected on re-auth                  |
| Unresolved P0 / P1 Security or Reliability Bugs                 | **`0`**                                                                                                             |
| Clean Uninstall Verification                                    | **100%** pilot laptops restore clean `hosts`, remove `VeyonixAgent` service, and wipe `ProgramData\Veyonix` cleanly |
