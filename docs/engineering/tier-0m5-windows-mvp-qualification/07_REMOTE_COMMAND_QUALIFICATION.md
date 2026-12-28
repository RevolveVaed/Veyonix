# Tier 0M.5 — 07: Remote Command (C2) Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `D (Section 5)`  
**Date:** `2026-12-28`  
**Status:** **`PARTIALLY VERIFIED`** _(Control-plane durable C2, RBAC, WebSocket + REST fallback, and Rust fail-closed capability matrix VERIFIED; live Windows execution of `LOCK_DEVICE`, `RESTART_AGENT`, `REFRESH_POLICY`, `SYNC_TELEMETRY`, `COLLECT_DIAGNOSTICS` BLOCKED)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Control Plane:** Compiled `apps/backend/dist/server.js`, `PostgreSQL 18.6`, hardened `Redis 8.0.6`.
- **Rust C2 Dispatcher Audited & Unit-Tested:** `apps/agent/crates/commands/src/dispatcher.rs` (`rustc 1.100.1`, `130 passed / 0 failed / 1 ignored`).
- **Windows Endpoint VM:** **UNAVAILABLE (`BLOCKED`)**

---

## 2. Test Objective

Validate real command authorization, durable state transitions, delivery acknowledgement, timeout/retry, duplicate handling, Redis disruption fallback, fail-closed unsupported commands, and actual Windows endpoint execution for supported commands (`GET_AGENT_STATUS`, `REFRESH_POLICY`, `SYNC_TELEMETRY`, `RESTART_AGENT`, `LOCK_DEVICE`, `COLLECT_DIAGNOSTICS`, `UPDATE_AGENT`).

---

## 3. Complete 14-Command Capability & Verification Matrix (`dispatcher.rs:59-136`)

| Command                | Agent Capability Status                                                                           | Control-Plane E2E      | Rust Unit Test                                | Real Windows Execution |
| ---------------------- | ------------------------------------------------------------------------------------------------- | ---------------------- | --------------------------------------------- | ---------------------- |
| `PING`                 | `Supported`                                                                                       | VERIFIED               | PASS                                          | **BLOCKED**            |
| `GET_AGENT_STATUS`     | `Supported`                                                                                       | VERIFIED               | PASS                                          | **BLOCKED**            |
| `REFRESH_POLICY`       | `Supported`                                                                                       | VERIFIED (REST + WS)   | PASS                                          | **BLOCKED**            |
| `SYNC_TELEMETRY`       | `Supported`                                                                                       | VERIFIED               | PASS                                          | **BLOCKED**            |
| `ENABLE_FOCUS_MODE`    | `Supported` (`60..28800s`)                                                                        | VERIFIED               | PASS                                          | **BLOCKED**            |
| `DISABLE_FOCUS_MODE`   | `Supported`                                                                                       | VERIFIED               | PASS                                          | **BLOCKED**            |
| `COLLECT_DIAGNOSTICS`  | `Supported` (secret-redacted)                                                                     | VERIFIED               | PASS                                          | **BLOCKED**            |
| `RESTART_AGENT`        | `Supported` (`ServiceSpecific(2)` SCM trigger)                                                    | VERIFIED               | PASS                                          | **BLOCKED**            |
| `LOCK_DEVICE`          | `Supported` (Windows: `LockWorkStation` / Session 0 `WTSDisconnectSession`)                       | VERIFIED               | PASS (pure Session 0 logic)                   | **BLOCKED**            |
| `UPDATE_AGENT`         | `PartiallySupported` (Ed25519 manifest/SHA-256/rollback verified; live MSI install unimplemented) | VERIFIED (fail-closed) | PASS (`UNSUPPORTED_CAPABILITY` on standalone) | **BLOCKED**            |
| `QUARANTINE_DEVICE`    | `UnsafeToEnable` (fail-closed until WFP allowlist VM-qualified)                                   | VERIFIED (rejected)    | PASS (`UNSUPPORTED_CAPABILITY`)               | N/A (fail-closed)      |
| `SHUTDOWN_AGENT`       | `UnsafeToEnable` (disabled by fleet safety policy)                                                | VERIFIED (rejected)    | PASS (`UNSUPPORTED_CAPABILITY`)               | N/A (fail-closed)      |
| `REFRESH_CERTIFICATE`  | `Unsupported` (Ed25519 challenge-response active)                                                 | VERIFIED (rejected)    | PASS (`UNSUPPORTED_CAPABILITY`)               | N/A (fail-closed)      |
| `UPDATE_CONFIGURATION` | `Unsupported`                                                                                     | VERIFIED (rejected)    | PASS (`UNSUPPORTED_CAPABILITY`)               | N/A (fail-closed)      |

---

## 4. Exact Verification Commands Executed Locally

```bash
# Backend C2 durable state, WS push, REST polling fallback, tenant RBAC, and device revocation disconnect:
NODE_ENV=test pnpm --filter=@veyonix/backend test:e2e
# -> AgentV1Ed25519AndRealtime.e2e.test.ts (5/5 PASS), Tier0KAdversarialSecurity.e2e.test.ts (7/7 PASS)

# Rust C2 dispatcher, Session 0 lock decision logic, timeout, and fail-closed tests:
cd apps/agent && cargo test --workspace --locked
# -> 130 passed, 0 failed, 1 ignored
```

### Verified Control-Plane Properties

- **Tenant & Device Authorization:** Cross-organization command issuance rejected (`403`/`404` under RLS + hierarchical RBAC); revoked devices immediately force-disconnected from `/ws/v1/agent` and rejected on REST polling.
- **Durable Command State & Idempotency:** PostgreSQL is source of truth; duplicate `idempotencyKey` handled cleanly; strict command state machine prevents terminal-state overwrite (`IRA-007`).
- **Delivery & Fallback:** Both real-time `/ws/v1/agent` push and offline REST polling (`GET /api/v1/agent/commands/pending` -> `POST /ack` -> `POST /result`) pass E2E.
- **Fail-Closed Guarantee (`DEF-014`):** `dispatcher.rs:345-377` proves zero stubbed/unimplemented commands ever return `CommandResult::Success`.

---

## 5. Exact Windows 11 VM Qualification Procedure (Remaining Gap)

On an isolated, recoverable Windows 11 VM with an interactive user logged in on Session 1 while `VeyonixAgent` runs in Session 0 (`NT AUTHORITY\SYSTEM`):

1. Issue `GET_AGENT_STATUS`, `REFRESH_POLICY`, `SYNC_TELEMETRY`, and `COLLECT_DIAGNOSTICS` from `/agents/:id` and verify `SUCCEEDED` results (and zero secrets in diagnostics payload).
2. Issue `RESTART_AGENT` -> confirm command reports `SUCCEEDED` BEFORE graceful drain, process exits with `ServiceSpecific(2)`, and Windows SCM automatically restarts `VeyonixAgent` within ~15s with a new PID.
3. Issue `LOCK_DEVICE` -> confirm `WTSDisconnectSession` immediately locks the active console session from Session 0 (no `rundll32.exe` spawn) and returns `SUCCEEDED`.
4. Issue `QUARANTINE_DEVICE` / `UPDATE_CONFIGURATION` -> confirm fail-closed rejection (`UNSUPPORTED_CAPABILITY`).
5. Stop Redis temporarily -> issue `REFRESH_POLICY` -> confirm command persists in PostgreSQL, delivers via REST polling fallback, and acknowledges cleanly after Redis restarts.

---

## 6. Pass/Fail Status & Limitations

- **Pass/Fail Status:** **`PARTIALLY VERIFIED`** (Backend C2 & Rust unit tests **PASS**; Real Windows Win32 execution **`BLOCKED`**).
- **Limitations:** Real Win32 `WTSDisconnectSession` behavior under Session 0 isolation and real SCM restart recovery on `ServiceSpecific(2)` remain unverified on Windows.
